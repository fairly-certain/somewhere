//! Local `--from <dir>` (fail-closed) and `--staged <dir>` activation entrypoints.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use sw_client_cli_core::error::{CliError, CliResult};

use crate::anti_rollback::check_anti_rollback;
use crate::layout::{
    install_root, is_valid_return_channel, now_rfc3339, read_staged, releases_dir,
};
use crate::manifest::{
    CHANNEL_LOCAL, MANIFEST_FILENAME, MANIFEST_SIGNATURE_FILENAME, MAX_COMPONENT_BINARY_BYTES,
    ReleaseManifest, canonicalize_manifest, default_protocols, encode_release_manifest,
    host_components,
};
use crate::manifest_verify::{file_sha256_and_size, scan_dist_layout};
use crate::transaction::{
    InstallOptions, TxInput, UpdateResult, UpdaterOptions, check_pinned, current_installed_digest,
    current_installed_version, run_host_transaction,
};
use crate::transaction_ops::{read_and_verify_manifest, verify_manifest_bytes};

/// Installs a local build from `directory` (`<os>-<arch>/<component>`).
/// Fail-closed: if EITHER `release-manifest.json` OR `release-manifest.sig` exists, both
/// are required and verified strictly via `verify_signed_manifest`.
pub fn install_local(
    opts: &UpdaterOptions<'_>,
    directory: &Path,
    install: &InstallOptions,
    err: &mut dyn Write,
) -> CliResult<UpdateResult> {
    opts.validate_host()?;
    let manifest_path = directory.join(MANIFEST_FILENAME);
    let sig_path = directory.join(MANIFEST_SIGNATURE_FILENAME);
    let has_manifest = fs::symlink_metadata(&manifest_path).is_ok();
    let has_sig = fs::symlink_metadata(&sig_path).is_ok();
    if has_manifest || has_sig {
        return install_signed_local(opts, directory, &manifest_path, &sig_path, install, err);
    }
    if !install.expect_manifest_digest.is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_MISSING",
            "--expect-manifest-digest requires a signed release-manifest.json and release-manifest.sig in --from",
        ));
    }
    let host_plat = opts.platform();
    let host_bin = directory.join(&host_plat).join("somewhere");
    if !host_bin.is_file() {
        return Err(CliError::new(
            "SW_UPDATE_LOCAL_INVALID",
            format!(
                "{} has no {host_plat}/somewhere for this host",
                directory.display()
            ),
        ));
    }
    opts.verify_component(&host_bin, &host_plat, "somewhere")?;
    for spec in host_components(&host_plat) {
        if spec.name == "somewhere" {
            continue;
        }
        let p = directory.join(&host_plat).join(spec.name);
        if p.exists() {
            opts.verify_component(&p, &host_plat, spec.name)?;
        }
    }
    let clock = opts.clock();
    let stamp: String = now_rfc3339(clock.as_ref())
        .replace(['-', ':'], "")
        .chars()
        .take(16)
        .collect();
    let commit = "00000000";
    let ver = format!("dev-{stamp}-{commit}");
    let mut platforms = BTreeMap::new();
    scan_dist_layout(directory, &mut platforms)?;
    let manifest = ReleaseManifest {
        build_version: ver.clone(),
        schema_version: 2,
        version: ver.clone(),
        channel: CHANNEL_LOCAL.to_owned(),
        commit: commit.to_owned(),
        dirty: false,
        build_date: now_rfc3339(clock.as_ref()),
        protocols: default_protocols(),
        platforms,
        clients: BTreeMap::new(),
    };
    let canonical = encode_release_manifest(&manifest)?;
    let (_, digest, digest12) = canonicalize_manifest(&canonical)?;
    let tx = TxInput {
        release_version: ver.clone(),
        release_dir_name: format!("{ver}-{digest12}"),
        manifest,
        canonical_bytes: canonical,
        sig_bytes: Vec::new(),
        manifest_digest: digest,
        signer_principal: String::new(),
        source_dir: directory.to_path_buf(),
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

fn install_signed_local(
    opts: &UpdaterOptions<'_>,
    directory: &Path,
    manifest_path: &Path,
    sig_path: &Path,
    install: &InstallOptions,
    err: &mut dyn Write,
) -> CliResult<UpdateResult> {
    let manifest_raw = fs::read(manifest_path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            CliError::new(
                "SW_UPDATE_MANIFEST_MISSING",
                "release-manifest.sig is present without release-manifest.json",
            )
        } else {
            CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("cannot read {}", manifest_path.display()),
            )
            .with_cause(e)
        }
    })?;
    let sig_raw = fs::read(sig_path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            CliError::new(
                "SW_UPDATE_SIGNATURE_MISSING",
                "release-manifest.json is present without release-manifest.sig; refusing unsigned local manifest",
            )
        } else {
            CliError::new(
                "SW_UPDATE_SIGNATURE_INVALID",
                format!("cannot read {}", sig_path.display()),
            )
            .with_cause(e)
        }
    })?;
    let verified = verify_manifest_bytes(opts, &manifest_raw, &sig_raw, install)?;
    check_pinned(&verified, &install.expect_manifest_digest, "")?;
    check_anti_rollback(
        opts.home_dir,
        &verified.manifest,
        &current_installed_version(opts),
        install.allow_downgrade,
    )?;
    let host_plat = opts.platform();
    let host_rel = verified.manifest.platforms.get(&host_plat).ok_or_else(|| {
        CliError::new(
            "SW_UPDATE_LOCAL_INVALID",
            format!("signed manifest has no {host_plat} entry"),
        )
    })?;
    if !host_rel.components.contains_key("somewhere") {
        return Err(CliError::new(
            "SW_UPDATE_LOCAL_INVALID",
            format!("signed manifest has no {host_plat}/somewhere component"),
        ));
    }
    for (plat_name, plat) in &verified.manifest.platforms {
        for (comp_name, comp) in &plat.components {
            let p = directory.join(plat_name).join(comp_name);
            let meta = fs::symlink_metadata(&p).map_err(|e| {
                CliError::new(
                    "SW_UPDATE_LOCAL_INVALID",
                    format!("signed manifest references missing {plat_name}/{comp_name}"),
                )
                .with_cause(e)
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CliError::new(
                    "SW_UPDATE_LOCAL_INVALID",
                    format!("component {plat_name}/{comp_name} must be a regular file"),
                ));
            }
            if comp.size <= 0 || (comp.size as u64) > MAX_COMPONENT_BINARY_BYTES {
                return Err(CliError::new(
                    "SW_UPDATE_MANIFEST_INVALID",
                    format!("component {plat_name}/{comp_name} has invalid manifest size"),
                ));
            }
            let (sha, size) = file_sha256_and_size(&p)?;
            if sha != comp.binary_sha256 || size != comp.size {
                return Err(CliError::new(
                    "SW_UPDATE_CHECKSUM_MISMATCH",
                    format!("component {plat_name}/{comp_name} does not match manifest"),
                ));
            }
            opts.verify_component(&p, plat_name, comp_name)?;
        }
    }
    let clock = opts.clock();
    let ver = verified.manifest.version.clone();
    let tx = TxInput {
        release_dir_name: format!("{ver}-{}", verified.digest12),
        release_version: ver,
        manifest: verified.manifest,
        canonical_bytes: verified.canonical_bytes,
        sig_bytes: sig_raw,
        manifest_digest: verified.digest,
        signer_principal: verified.signer_principal,
        source_dir: directory.to_path_buf(),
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

/// Activates a release already committed under `<install_root>/releases/`.
pub fn install_staged(
    opts: &UpdaterOptions<'_>,
    install: &InstallOptions,
    err: &mut dyn Write,
) -> CliResult<UpdateResult> {
    opts.validate_host()?;
    let rel_root = fs::canonicalize(releases_dir(&install_root(opts.home_dir))).map_err(|e| {
        CliError::new(
            "SW_UPDATE_STAGED_INVALID",
            "this host has no releases directory",
        )
        .with_cause(e)
    })?;
    let dir = fs::canonicalize(Path::new(&install.staged)).map_err(|e| {
        CliError::new(
            "SW_UPDATE_STAGED_INVALID",
            format!("cannot read staged {}", install.staged),
        )
        .with_cause(e)
    })?;
    if dir.parent() != Some(rel_root.as_path()) || !dir.is_dir() {
        return Err(CliError::new(
            "SW_UPDATE_STAGED_INVALID",
            format!("{} is not under {}", install.staged, rel_root.display()),
        ));
    }
    let (verified, sig_raw) = read_and_verify_manifest(opts, &dir, install)?;
    check_pinned(&verified, &install.expect_manifest_digest, &install.channel)?;
    check_anti_rollback(
        opts.home_dir,
        &verified.manifest,
        &current_installed_version(opts),
        install.allow_downgrade,
    )?;
    if !install.version.is_empty() && verified.manifest.version != install.version {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!(
                "staged release is {}, not {}",
                verified.manifest.version, install.version
            ),
        ));
    }
    let base_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    let expected_name = format!("{}-{}", verified.manifest.version, verified.digest12);
    if base_name != expected_name {
        return Err(CliError::new(
            "SW_UPDATE_INSTALLED_MISMATCH",
            format!("staged release directory {base_name} does not match manifest"),
        ));
    }
    let mut return_channel = install.return_channel.clone();
    if verified.manifest.channel == CHANNEL_LOCAL
        && let Ok(Some(staged)) = read_staged(opts.home_dir)
        && staged.manifest_digest == verified.digest
        && is_valid_return_channel(&staged.return_channel)
    {
        return_channel = staged.return_channel;
    }
    let clock = opts.clock();
    let ver = verified.manifest.version.clone();
    let tx = TxInput {
        release_version: ver,
        release_dir_name: base_name,
        manifest: verified.manifest,
        canonical_bytes: verified.canonical_bytes,
        sig_bytes: sig_raw,
        manifest_digest: verified.digest,
        signer_principal: verified.signer_principal,
        source_dir: dir,
        apply_daemon: install.apply_daemon,
        stage_only: false,
        wait_for_drain: install.wait_for_drain,
        if_idle: install.if_idle,
        return_channel,
        allow_downgrade: install.allow_downgrade,
        signers_path: install.signers_path.clone(),
        allow_dev_signers: install.allow_dev_signers.clone(),
        tx_start_ms: clock.now_ms(),
        from_digest: current_installed_digest(opts.home_dir),
        health_gate_ms: 0,
    };
    run_host_transaction(opts, tx, err)
}
