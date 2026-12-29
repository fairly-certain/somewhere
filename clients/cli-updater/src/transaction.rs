//! Update transaction state machine: remote install and host transaction flow.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use sw_client_cli_core::error::{CliError, CliResult};

use crate::anti_rollback::check_anti_rollback;
use crate::daemon_gate::{
    check_idle, probe_daemon, reconcile_and_give_way, staged_daemon_build, wait_for_daemon_health,
};
use crate::https::UpdateStatus;
use crate::layout::{
    DEV_OVERRIDE_FILENAME, MAX_STATE_FILE_BYTES, STATE_APPLYING, STATE_ERROR, STATE_SCHEMA_VERSION,
    STATE_STAGED, StagedRelease, UpdateStateError, bin_path, current_link, install_root,
    normalize_return_channel, now_rfc3339, read_bounded_regular_file, releases_dir,
    stage_and_commit_release, write_staged,
};
use crate::links::{ActivateRequest, activate_release, preflight_links, version_from_target};
use crate::manifest::{
    CHANNEL_LOCAL, MANIFEST_FILENAME, MAX_MANIFEST_BYTES, parse_release_manifest,
};
use crate::manifest_verify::{extract_component, file_sha256_and_size, verify_file_digest};
use crate::release_bundle::prepare_docker_bundle;
use crate::transaction_local::{install_local, install_staged};
use crate::transaction_ops::{
    auto_rollback, drain_store, finalize_activation, is_daemon_managed, read_and_verify_manifest,
    reconcile_metadata, record_state, restart_siblings, verify_manifest_bytes, with_privileged,
};
pub(crate) use crate::transaction_types::TxInput;
pub use crate::transaction_types::{
    DEFAULT_DRAIN_POLL_MS, DEFAULT_DRAIN_TIMEOUT_MS, DEFAULT_HEALTH_GATE_TIMEOUT_MS,
    DISK_PREFLIGHT_MARGIN_BYTES, DiskProbe, InstallOptions, UpdateResult, UpdaterOptions,
};
use crate::trust_roots::VerifiedManifest;

/// Checks whether a newer release is available without downloading or changing state.
pub fn check_update(
    opts: &UpdaterOptions<'_>,
    install: &InstallOptions,
) -> CliResult<UpdateStatus> {
    opts.validate_host()?;
    let mut source = opts.source.clone().unwrap_or_default();
    if !install.channel.is_empty() {
        source.channel = install.channel.clone();
    }
    if !install.mirror_url.is_empty() {
        source.mirror_url = install.mirror_url.clone();
    }
    let rel = source.resolve(&install.version)?;
    let current = current_installed_version(opts);
    Ok(UpdateStatus {
        update_available: rel.version != current,
        current,
        available: rel.version,
        channel: install.channel.clone(),
    })
}

/// Executes an update from `--from`, `--staged`, or a signed HTTPS release source.
pub fn install_with_options(
    opts: &UpdaterOptions<'_>,
    install: &InstallOptions,
    err: &mut dyn Write,
) -> CliResult<UpdateResult> {
    if !install.from.is_empty() {
        return install_local(opts, Path::new(&install.from), install, err);
    }
    if !install.staged.is_empty() {
        return install_staged(opts, install, err);
    }
    opts.validate_host()?;
    let mut source = opts.source.clone().unwrap_or_default();
    if !install.channel.is_empty() {
        source.channel = install.channel.clone();
    }
    if !install.mirror_url.is_empty() {
        source.mirror_url = install.mirror_url.clone();
    }
    let release = source.resolve(&install.version)?;
    let tmp = tempfile::Builder::new()
        .prefix("sw-update-")
        .tempdir()
        .map_err(|e| {
            CliError::new("SW_UPDATE_TEMP_FAILED", "cannot create workspace").with_cause(e)
        })?;
    source.download_manifest(&release, tmp.path())?;
    let (verified, sig_raw) = read_and_verify_manifest(opts, tmp.path(), install)?;
    if verified.manifest.version != release.version {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!(
                "manifest version {:?} != resolved {:?}",
                verified.manifest.version, release.version
            ),
        ));
    }
    check_pinned(&verified, &install.expect_manifest_digest, &install.channel)?;
    check_anti_rollback(
        opts.home_dir,
        &verified.manifest,
        &current_installed_version(opts),
        install.allow_downgrade,
    )?;
    source.download_components(&release, &verified.manifest, tmp.path())?;

    let extracted = tmp.path().join("extracted");
    for (platform, plat) in &verified.manifest.platforms {
        for (name, comp) in &plat.components {
            let archive_path = tmp.path().join(&comp.archive);
            verify_file_digest(&archive_path, &comp.archive_sha256, &comp.archive)?;
            let dest = extracted.join(platform).join(name);
            extract_component(&archive_path, name, &dest)?;
            let (sha, size) = file_sha256_and_size(&dest)?;
            if sha != comp.binary_sha256 || size != comp.size {
                return Err(CliError::new(
                    "SW_UPDATE_CHECKSUM_MISMATCH",
                    format!("binary verification failed for {platform}/{name}"),
                ));
            }
            opts.verify_component(&dest, platform, name)?;
        }
    }
    let clock = opts.clock();
    let tx = TxInput {
        release_dir_name: format!("{}-{}", release.version, verified.digest12),
        release_version: release.version,
        manifest: verified.manifest,
        canonical_bytes: verified.canonical_bytes,
        sig_bytes: sig_raw,
        manifest_digest: verified.digest,
        signer_principal: verified.signer_principal,
        source_dir: extracted,
        apply_daemon: install.apply_daemon,
        stage_only: install.stage_only,
        wait_for_drain: install.wait_for_drain,
        if_idle: install.if_idle,
        return_channel: install.return_channel.clone(),
        allow_downgrade: install.allow_downgrade,
        signers_path: install.signers_path.clone(),
        allow_dev_signers: install.allow_dev_signers.clone(),
        tx_start_ms: clock.now_ms(),
        from_digest: current_installed_digest(opts.home_dir),
        health_gate_ms: 0,
    };
    run_host_transaction(opts, tx, err)
}

pub(crate) fn run_host_transaction(
    opts: &UpdaterOptions<'_>,
    mut tx: TxInput,
    err_out: &mut dyn Write,
) -> CliResult<UpdateResult> {
    let clock = opts.clock();
    let root = install_root(opts.home_dir);
    opts.check_disk(&tx.manifest, tx.canonical_bytes.len() + tx.sig_bytes.len())?;

    let already_staged =
        fs::symlink_metadata(releases_dir(&root).join(&tx.release_dir_name)).is_ok();
    let release_dir = stage_and_commit_release(
        &root,
        &tx.release_dir_name,
        &tx.canonical_bytes,
        &tx.sig_bytes,
        &tx.manifest,
        &tx.source_dir,
    )?;
    if already_staged && !tx.sig_bytes.is_empty() {
        // Re-verify the detached signature read from the reused release dir against trust roots.
        let verify_opts = InstallOptions {
            signers_path: tx.signers_path.clone(),
            allow_dev_signers: tx.allow_dev_signers.clone(),
            ..InstallOptions::default()
        };
        let (reverified, _) = read_and_verify_manifest(opts, &release_dir, &verify_opts)?;
        if reverified.digest != tx.manifest_digest {
            return Err(CliError::new(
                "SW_UPDATE_INSTALLED_MISMATCH",
                "reused staged release manifest digest does not match verified release",
            ));
        }
        let _ = verify_manifest_bytes(
            opts,
            &reverified.canonical_bytes,
            &tx.sig_bytes,
            &verify_opts,
        )?;
    }
    let staged_return_ch = if tx.manifest.channel == CHANNEL_LOCAL && !tx.return_channel.is_empty()
    {
        normalize_return_channel(&tx.return_channel).to_owned()
    } else {
        String::new()
    };
    write_staged(
        opts.home_dir,
        &StagedRelease {
            schema_version: STATE_SCHEMA_VERSION,
            version: tx.release_version.clone(),
            channel: tx.manifest.channel.clone(),
            path: release_dir.display().to_string(),
            manifest_digest: tx.manifest_digest.clone(),
            return_channel: staged_return_ch,
            staged_at: now_rfc3339(clock.as_ref()),
        },
    )?;

    let mut staged_res = UpdateResult {
        version: tx.release_version.clone(),
        active_path: bin_path(opts.home_dir, "somewhere").display().to_string(),
        manifest_digest: tx.manifest_digest.clone(),
        release_dir: release_dir.display().to_string(),
        signer_principal: tx.signer_principal.clone(),
        staged: true,
        ..UpdateResult::default()
    };
    if tx.stage_only {
        record_state(
            opts.home_dir,
            &tx,
            STATE_STAGED,
            Vec::new(),
            None,
            clock.as_ref(),
        )?;
        return with_privileged(opts, staged_res, &release_dir, &tx);
    }

    let platform = opts.platform();
    let _ = preflight_links(opts.home_dir, &platform, tx.apply_daemon)?;
    if tx.if_idle
        && let Some(reason) = check_idle(opts)?
    {
        record_state(
            opts.home_dir,
            &tx,
            STATE_STAGED,
            Vec::new(),
            None,
            clock.as_ref(),
        )?;
        staged_res.deferred = true;
        staged_res.defer_reason = reason;
        return with_privileged(opts, staged_res, &release_dir, &tx);
    }

    let has_swd = tx
        .manifest
        .platforms
        .get(&platform)
        .is_some_and(|p| p.components.contains_key("swd"));
    let has_docker_bundle = tx
        .manifest
        .platforms
        .get(&platform)
        .is_some_and(|p| p.components.contains_key("sw-kind-docker"));
    let store_path = opts.store_path();
    let staged_swd = release_dir.join(&platform).join("swd");
    if opts.host_os == "linux" && has_docker_bundle {
        let daemon_dir = release_dir.join(&platform);
        prepare_docker_bundle(
            &daemon_dir,
            &daemon_dir,
            opts.runner().as_ref(),
            clock.as_ref(),
            opts.runner.is_none(),
        )?;
    }
    let mut waited_for_drain = false;
    if has_swd && (tx.apply_daemon || store_path.exists()) {
        waited_for_drain = drain_store(opts, &tx, &staged_swd, &store_path, clock.as_ref())?;
        if waited_for_drain
            && tx.if_idle
            && let Some(reason) = check_idle(opts)?
        {
            record_state(
                opts.home_dir,
                &tx,
                STATE_STAGED,
                Vec::new(),
                None,
                clock.as_ref(),
            )?;
            staged_res.deferred = true;
            staged_res.defer_reason = reason;
            staged_res.waited_for_drain = true;
            return with_privileged(opts, staged_res, &release_dir, &tx);
        }
    }

    record_state(
        opts.home_dir,
        &tx,
        STATE_APPLYING,
        Vec::new(),
        None,
        clock.as_ref(),
    )?;
    let daemon_managed = is_daemon_managed(opts);
    let (before_daemon, expected_build) = if has_swd && (tx.apply_daemon || daemon_managed) {
        (
            probe_daemon(opts).ok().flatten(),
            staged_daemon_build(opts, &staged_swd),
        )
    } else {
        (None, String::new())
    };
    let from_version = current_installed_version(opts);

    let activated = match activate_release(
        &ActivateRequest {
            home: opts.home_dir,
            platform: &platform,
            release_dir: &release_dir,
            manifest: &tx.manifest,
            apply_daemon: tx.apply_daemon,
            daemon_managed,
            path_env: &opts.path_env(),
        },
        err_out,
    ) {
        Ok(a) => a,
        Err(e) => {
            let _ = record_state(
                opts.home_dir,
                &tx,
                STATE_ERROR,
                Vec::new(),
                Some(UpdateStateError {
                    reason: "SW_UPDATE_ACTIVATE_FAILED".to_owned(),
                    message: e.to_string(),
                }),
                clock.as_ref(),
            );
            return Err(e);
        }
    };

    let mut result = UpdateResult {
        version: tx.release_version.clone(),
        active_path: bin_path(opts.home_dir, "somewhere").display().to_string(),
        previous_target: activated.previous_target,
        manifest_digest: tx.manifest_digest.clone(),
        release_dir: release_dir.display().to_string(),
        signer_principal: tx.signer_principal.clone(),
        daemon_applied: activated.daemon_applied,
        waited_for_drain,
        ..UpdateResult::default()
    };

    if !has_swd || (!tx.apply_daemon && !daemon_managed) {
        finalize_activation(opts, &tx, &release_dir, &mut result, clock.as_ref())?;
        return with_privileged(opts, result, &release_dir, &tx);
    }

    if let Err(e) = reconcile_and_give_way(opts, tx.apply_daemon, before_daemon.as_ref()) {
        return auto_rollback(
            opts,
            &activated.snapshot,
            &release_dir,
            &from_version,
            &tx,
            &expected_build,
            before_daemon.as_ref(),
            e,
            clock.as_ref(),
        );
    }

    let hg_start = clock.now_ms();
    let gate_res = wait_for_daemon_health(opts, before_daemon.as_ref(), &expected_build);
    tx.health_gate_ms = clock.now_ms().saturating_sub(hg_start).max(0);
    if let Err(e) = gate_res {
        return auto_rollback(
            opts,
            &activated.snapshot,
            &release_dir,
            &from_version,
            &tx,
            &expected_build,
            before_daemon.as_ref(),
            e,
            clock.as_ref(),
        );
    }
    match restart_siblings(opts) {
        Ok(restarted) => result.restarted_siblings = restarted,
        Err(e) => {
            let _ = reconcile_metadata(opts, &tx, &release_dir, &mut result, clock.as_ref());
            let _ = record_state(
                opts.home_dir,
                &tx,
                STATE_ERROR,
                Vec::new(),
                Some(UpdateStateError {
                    reason: "SW_UPDATE_SIBLING_RESTART_FAILED".to_owned(),
                    message: e.to_string(),
                }),
                clock.as_ref(),
            );
            return Err(e);
        }
    }
    finalize_activation(opts, &tx, &release_dir, &mut result, clock.as_ref())?;
    with_privileged(opts, result, &release_dir, &tx)
}

pub(crate) fn check_pinned(
    verified: &VerifiedManifest,
    expect: &str,
    channel: &str,
) -> CliResult<()> {
    if !expect.is_empty() && verified.digest != expect {
        return Err(CliError::new(
            "SW_UPDATE_DIGEST_MISMATCH",
            format!("manifest digest {} != pinned {expect}", verified.digest),
        ));
    }
    if !channel.is_empty() && verified.manifest.channel != channel {
        return Err(CliError::new(
            "SW_UPDATE_CHANNEL_MISMATCH",
            format!(
                "manifest channel {} != requested {channel}",
                verified.manifest.channel
            ),
        ));
    }
    Ok(())
}

pub(crate) fn current_installed_version(opts: &UpdaterOptions<'_>) -> String {
    if let Ok(target) = fs::read_link(current_link(&install_root(opts.home_dir))) {
        return version_from_target(&target.display().to_string());
    }
    if let Ok(target) = fs::read_link(bin_path(opts.home_dir, "somewhere")) {
        return version_from_target(&target.display().to_string());
    }
    opts.current_version.clone()
}

pub(crate) fn current_installed_digest(home: &Path) -> String {
    let Ok(dir) = fs::canonicalize(current_link(&install_root(home))) else {
        return String::new();
    };
    let Ok(Some(raw)) =
        read_bounded_regular_file(home, &dir.join(MANIFEST_FILENAME), MAX_MANIFEST_BYTES)
    else {
        return String::new();
    };
    parse_release_manifest(&raw)
        .map(|(_, _, d, _)| d)
        .unwrap_or_default()
}

/// Returns `<home>/.local/share/somewhere/dev-override.json`.
pub fn dev_override_path(home: &Path) -> PathBuf {
    install_root(home).join(DEV_OVERRIDE_FILENAME)
}

/// Reads a bounded state file under `home`.
pub fn read_state_file(home: &Path, path: &Path) -> CliResult<Option<Vec<u8>>> {
    read_bounded_regular_file(home, path, MAX_STATE_FILE_BYTES)
}
