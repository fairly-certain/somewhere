//! K4 bundle staging, SHA-256 verification, atomic `.current` pointer swap, `.previous`
//! directory rotation, and daemon upgrade submission for `sw provider install` and `sw provider update`.

use std::collections::BTreeMap;
use std::path::Path;

use clap::ArgMatches;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_client_cli_core::config;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;

use crate::helpers::{
    render_operation_outcome, resolve_config_path, submit_intent_cmd, write_line, write_structured,
};
use crate::provider::feed::{
    BLOOD_PROVIDER_FEED_ENV, blood_bundle_release_urls, blood_provider_feed, first_party_bundle_id,
    is_first_party_blood_provider, is_local_feed, stage_from_blood_feed,
};
use crate::provider::install_fs::{
    BUNDLE_CURRENT_FILE, bundles_root, read_current_target, rotate_previous_dir,
    verify_bundle_signature,
};
use crate::provider::sign::{
    BUNDLE_SIGNATURE, CONFORMANCE_FILE, CONFORMANCE_SIGNATURE, bundle_executable,
    bundle_generation_digest, is_lower_hex_64, is_sha256_prefixed, sha256_hex, validate_bundle_id,
};

/// Exact `install.json` schema accepted by `daemon/extensions/src/installed/record.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallRecord {
    executable: String,
    executable_sha256: String,
    trust: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conformance: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct StagedBundle {
    pub(crate) bundle: String,
    pub(crate) version: String,
    pub(crate) generation: String,
    pub(crate) executable: String,
    pub(crate) executable_sha256: String,
    pub(crate) manifest_digest: String,
    pub(crate) schemas_digest: String,
    pub(crate) trust: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) signer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) conformance: Option<String>,
    pub(crate) staged_dir: String,
    pub(crate) previous_slot: Option<String>,
    pub(crate) current_slot: String,
}

#[derive(Debug, Clone, Serialize)]
struct InstallOutput {
    #[serde(flatten)]
    staged: StagedBundle,
    instance: Option<String>,
    status: String,
}

/// Forward upgrade arguments matching `daemon/extensions/src/upgrade.rs`.
#[derive(Debug, Clone, Serialize)]
struct UpgradeArgs {
    action: String,
    bundle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    promote_authoritative: Option<bool>,
}

struct ValidatedBundle {
    bundle_id: String,
    version: String,
    manifest_text: String,
    schemas_text: String,
    exe_name: String,
    exe_bytes: Vec<u8>,
    exe_sha: String,
    manifest_digest: String,
    schemas_digest: String,
    generation: String,
    signer: Option<String>,
    conformance_digest: Option<String>,
    optional_files: Vec<(&'static str, Vec<u8>)>,
}

/// Canonical content-addressed generation directory name: full 64 lowercase hex chars.
fn generation_slot(generation: &str) -> CliResult<String> {
    let hex = generation.strip_prefix("sha256:").unwrap_or(generation);
    if !is_lower_hex_64(hex) {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("invalid bundle generation digest {generation:?}"),
        ));
    }
    Ok(hex.to_owned())
}

fn validate_source_bundle(
    ctx: &CliCtx<'_>,
    source_dir: &Path,
    expected_bundle: Option<&str>,
    untrusted: bool,
) -> CliResult<ValidatedBundle> {
    if !source_dir.is_dir() {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("provider directory {} does not exist", source_dir.display()),
        ));
    }
    let manifest_text = std::fs::read_to_string(source_dir.join("manifest.json"))
        .map_err(|e| CliError::new("SW_BUNDLE_INVALID", format!("manifest.json: {e}")))?;
    let schemas_text = std::fs::read_to_string(source_dir.join("schemas.json"))
        .map_err(|e| CliError::new("SW_BUNDLE_INVALID", format!("schemas.json: {e}")))?;
    let manifest: Value = serde_json::from_str(&manifest_text)
        .map_err(|e| CliError::new("SW_BUNDLE_INVALID", format!("parse manifest.json: {e}")))?;
    let bundle_id = manifest
        .get("bundle")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    validate_bundle_id(bundle_id)?;
    if let Some(expected) = expected_bundle
        && expected != bundle_id
    {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("update target {expected:?} does not match manifest bundle {bundle_id:?}"),
        ));
    }
    let version = manifest
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if version.is_empty() {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            "manifest.json is missing version",
        ));
    }
    let exe_path = bundle_executable(source_dir)?;
    let exe_name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CliError::new("SW_BUNDLE_EXECUTABLE", "invalid executable filename"))?
        .to_owned();
    let exe_bytes = std::fs::read(&exe_path).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_EXECUTABLE",
            format!("read {}: {e}", exe_path.display()),
        )
    })?;
    let exe_sha = sha256_hex(&exe_bytes);
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text)
        .map_err(|e| CliError::new("SW_BUNDLE_INVALID", format!("manifest digest: {e}")))?
        .to_string();
    let schemas_digest = sw_digest::digest::<sw_digest::Payload>(&schemas_text)
        .map_err(|e| CliError::new("SW_BUNDLE_INVALID", format!("schemas digest: {e}")))?
        .to_string();
    let generation = bundle_generation_digest(&manifest_digest, &exe_sha)?;

    let signer = if untrusted {
        Some(verify_bundle_signature(
            ctx,
            source_dir,
            &manifest_text,
            &schemas_text,
            &exe_sha,
        )?)
    } else {
        None
    };

    let mut optional_files = Vec::new();
    let mut conformance_digest = None;
    for opt_file in [BUNDLE_SIGNATURE, CONFORMANCE_FILE, CONFORMANCE_SIGNATURE] {
        let src = source_dir.join(opt_file);
        if src.is_file() {
            let bytes = std::fs::read(&src).map_err(|e| {
                CliError::new("SW_BUNDLE_INSTALL_FAILED", format!("read {opt_file}: {e}"))
            })?;
            if opt_file == CONFORMANCE_FILE {
                conformance_digest = Some(format!("sha256:{}", sha256_hex(&bytes)));
            }
            optional_files.push((opt_file, bytes));
        }
    }

    Ok(ValidatedBundle {
        bundle_id: bundle_id.to_owned(),
        version: version.to_owned(),
        manifest_text,
        schemas_text,
        exe_name,
        exe_bytes,
        exe_sha,
        manifest_digest,
        schemas_digest,
        generation,
        signer,
        conformance_digest,
        optional_files,
    })
}

/// Validates, hashes, and stages a bundle directory into `<state>/bundles/<bundle>/<64-hex>/`.
/// When `swap_current` is true, atomically rotates `.previous/` as a directory and updates `.current`.
pub(crate) fn stage_bundle(
    ctx: &CliCtx<'_>,
    source_dir: &Path,
    expected_bundle: Option<&str>,
    untrusted: bool,
    swap_current: bool,
) -> CliResult<StagedBundle> {
    stage_bundle_with_options(
        ctx,
        source_dir,
        expected_bundle,
        untrusted,
        None,
        None,
        swap_current,
    )
}

pub(crate) fn stage_bundle_with_options(
    ctx: &CliCtx<'_>,
    source_dir: &Path,
    expected_bundle: Option<&str>,
    untrusted: bool,
    expected_digest: Option<&str>,
    feed_signer: Option<String>,
    swap_current: bool,
) -> CliResult<StagedBundle> {
    let valid = validate_source_bundle(
        ctx,
        source_dir,
        expected_bundle,
        untrusted && feed_signer.is_none(),
    )?;
    if let Some(want) = expected_digest
        && valid.generation != want
    {
        return Err(CliError::new(
            "SW_MODULE_UPGRADE_DIGEST_MISMATCH",
            format!(
                "staged generation {} does not match expected digest {want}",
                valid.generation
            ),
        ));
    }
    let signer = valid.signer.or(feed_signer);
    let slot = generation_slot(&valid.generation)?;
    let bundle_dir = bundles_root(ctx).join(&valid.bundle_id);
    let previous = read_current_target(&bundle_dir).filter(|(name, _)| name != &slot);
    let staged_dir = bundle_dir.join(&slot);
    std::fs::create_dir_all(&staged_dir).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_INSTALL_FAILED",
            format!("create {}: {e}", staged_dir.display()),
        )
    })?;

    write_atomic(
        &staged_dir.join("manifest.json"),
        valid.manifest_text.as_bytes(),
        0o600,
        0o750,
    )?;
    write_atomic(
        &staged_dir.join("schemas.json"),
        valid.schemas_text.as_bytes(),
        0o600,
        0o750,
    )?;
    write_atomic(
        &staged_dir.join(&valid.exe_name),
        &valid.exe_bytes,
        0o700,
        0o750,
    )?;
    for (name, bytes) in &valid.optional_files {
        write_atomic(&staged_dir.join(name), bytes, 0o600, 0o750)?;
    }

    let trust = if untrusted { "untrusted" } else { "trusted" }.to_owned();
    let record = InstallRecord {
        executable: valid.exe_name.clone(),
        executable_sha256: valid.exe_sha.clone(),
        trust: trust.clone(),
        signer: signer.clone(),
        conformance: valid.conformance_digest.clone(),
    };
    let record_bytes = serde_json::to_vec_pretty(&record)
        .map_err(|e| CliError::new("SW_BUNDLE_INSTALL_FAILED", format!("install.json: {e}")))?;
    write_atomic(
        &staged_dir.join("install.json"),
        &record_bytes,
        0o600,
        0o750,
    )?;

    let previous_slot = previous.as_ref().map(|(name, _)| name.clone());
    if swap_current {
        if let Some((_, prev_dir)) = &previous {
            rotate_previous_dir(&bundle_dir, prev_dir)?;
        }
        write_atomic(
            &bundle_dir.join(BUNDLE_CURRENT_FILE),
            format!("{slot}\n").as_bytes(),
            0o600,
            0o750,
        )?;
    }

    Ok(StagedBundle {
        bundle: valid.bundle_id,
        version: valid.version,
        generation: valid.generation,
        executable: valid.exe_name,
        executable_sha256: valid.exe_sha,
        manifest_digest: valid.manifest_digest,
        schemas_digest: valid.schemas_digest,
        trust,
        signer,
        conformance: valid.conformance_digest,
        staged_dir: staged_dir.display().to_string(),
        previous_slot,
        current_slot: slot,
    })
}

pub(crate) fn cmd_install(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let feed = blood_provider_feed();
    cmd_install_with_feed(ctx, sub, &feed)
}

pub(crate) fn cmd_install_with_feed(
    ctx: &mut CliCtx<'_>,
    sub: &ArgMatches,
    feed: &str,
) -> CliResult<()> {
    let dir = sub
        .get_one::<String>("directory")
        .map(String::as_str)
        .unwrap_or(".");
    let untrusted = sub.get_flag("untrusted");
    if sub.get_flag("allow-destinations") {
        return Err(CliError::new(
            "SW_POLICY_UNSUPPORTED",
            "--allow-destinations is not yet implemented by sw provider install; grant destinations explicitly in policy.yaml or via sw access grant",
        ));
    }
    let instance = sub.get_one::<String>("instance").cloned();

    let source_path = Path::new(dir);
    let staged = if !source_path.is_dir() && is_first_party_blood_provider(dir) {
        let bundle_id = first_party_bundle_id(dir);
        stage_from_blood_feed(ctx, feed, &bundle_id, untrusted, None)?
    } else {
        stage_bundle(ctx, source_path, None, untrusted, true)?
    };
    if let Some(inst) = &instance {
        let cfg_path = resolve_config_path(ctx);
        let manifest_val: Value = serde_json::from_slice(
            &std::fs::read(Path::new(&staged.staged_dir).join("manifest.json")).map_err(|e| {
                CliError::new("SW_BUNDLE_INVALID", format!("read staged manifest: {e}"))
            })?,
        )
        .map_err(|e| CliError::new("SW_BUNDLE_INVALID", format!("parse staged manifest: {e}")))?;
        let kind = manifest_val
            .pointer("/provider/kind")
            .and_then(Value::as_str)
            .unwrap_or(&staged.bundle);
        config::upsert_instance_with_config(&cfg_path, inst, kind, &BTreeMap::new())?;
    }

    let output = InstallOutput {
        staged,
        instance,
        status: "installed".to_owned(),
    };
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &output);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "Installed {} {} ({}, trust={}, slot={}).",
            output.staged.bundle,
            output.staged.version,
            output.staged.generation,
            output.staged.trust,
            output.staged.current_slot
        ),
    )
}

pub(crate) fn cmd_update(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let feed = blood_provider_feed();
    cmd_update_with_feed(ctx, sub, &feed)
}

pub(crate) fn cmd_update_with_feed(
    ctx: &mut CliCtx<'_>,
    sub: &ArgMatches,
    feed: &str,
) -> CliResult<()> {
    let bundle = sub
        .get_one::<String>("bundle")
        .map(String::as_str)
        .unwrap_or("all")
        .trim();
    let offline = sub.get_flag("offline");
    let reference = sub
        .get_one::<String>("ref")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let registry = sub
        .get_one::<String>("registry")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let version = sub
        .get_one::<String>("version")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let digest = sub
        .get_one::<String>("digest")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let promote = sub.get_flag("promote");

    if offline {
        if let Some(ref_path) = reference.as_deref() {
            let src_dir = Path::new(ref_path);
            if !src_dir.is_dir() {
                return Err(CliError::new(
                    "SW_BUNDLE_INVALID",
                    format!(
                        "update --ref {} is not a local bundle directory",
                        src_dir.display()
                    ),
                ));
            }
            let expected = (bundle != "all").then_some(bundle);
            if let Some(id) = expected {
                validate_bundle_id(id)?;
            }
            let staged = stage_bundle_with_options(
                ctx,
                src_dir,
                expected,
                false,
                digest.as_deref(),
                None,
                true,
            )?;
            if ctx.opts.format.is_structured() {
                return write_structured(ctx, &staged);
            }
            return write_line(
                &mut *ctx.io.stdout,
                format!(
                    "Updated {} offline to {} ({}, previous={}).",
                    staged.bundle,
                    staged.version,
                    staged.generation,
                    staged.previous_slot.as_deref().unwrap_or("-")
                ),
            );
        }
        if bundle != "all" && is_first_party_blood_provider(bundle) && is_local_feed(feed) {
            let bundle_id = first_party_bundle_id(bundle);
            let staged = stage_from_blood_feed(ctx, feed, &bundle_id, false, digest.as_deref())?;
            if ctx.opts.format.is_structured() {
                return write_structured(ctx, &staged);
            }
            return write_line(
                &mut *ctx.io.stdout,
                format!(
                    "Updated {} offline from local feed to {} ({}, previous={}).",
                    staged.bundle,
                    staged.version,
                    staged.generation,
                    staged.previous_slot.as_deref().unwrap_or("-")
                ),
            );
        }
        return Err(CliError::new(
            "SW_BUNDLE_REGISTRY_UNKNOWN",
            format!(
                "offline bundle update for {bundle:?} requires --ref <local-bundle-dir> or {BLOOD_PROVIDER_FEED_ENV} pointing to a local signed feed"
            ),
        ));
    }

    if bundle == "all" {
        return Err(CliError::new(
            "SW_USAGE",
            "online bundle update requires an explicit bundle ID",
        ));
    }
    validate_bundle_id(bundle)?;
    if let Some(d) = &digest
        && !is_sha256_prefixed(d)
    {
        return Err(CliError::new(
            "SW_USAGE",
            format!("--digest {d:?} must be sha256:<64 lowercase hex>"),
        ));
    }
    let (resolved_bundle, resolved_registry, resolved_reference) =
        if reference.is_none() && registry.is_none() && is_first_party_blood_provider(bundle) {
            let id = first_party_bundle_id(bundle);
            let urls = blood_bundle_release_urls(
                feed,
                &id,
                sw_client_cli_core::version::go_os(),
                sw_client_cli_core::version::go_arch(),
            );
            (id, Some(feed.to_owned()), Some(urls.archive_url))
        } else if reference.is_none() && registry.is_none() {
            return Err(CliError::new(
                "SW_BUNDLE_REGISTRY_UNKNOWN",
                format!("bundle update for {bundle:?} requires --registry or --ref"),
            ));
        } else {
            (bundle.to_owned(), registry, reference)
        };
    let args = serde_json::to_value(UpgradeArgs {
        action: "upgrade".to_owned(),
        bundle: resolved_bundle.clone(),
        registry: resolved_registry,
        reference: resolved_reference,
        version,
        digest,
        promote_authoritative: promote.then_some(true),
    })
    .map_err(|e| CliError::new("SW_BUNDLE_INSTALL_FAILED", e.to_string()))?;
    let op = submit_intent_cmd(
        ctx,
        sw_names::KERNEL_MODULE_UPGRADE_V1,
        &args,
        None,
        false,
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        let parsed_body = serde_json::from_str::<Value>(&op.body).ok();
        let to_gen = parsed_body.as_ref().and_then(|v| {
            v.pointer("/receipt/to_generation")
                .or_else(|| v.pointer("/output/to_generation"))
                .or_else(|| v.get("to_generation"))
                .and_then(Value::as_str)
        });
        if let Some(to_gen) = to_gen {
            write_line(
                &mut *ctx.io.stdout,
                format!("updated {resolved_bundle} to {to_gen} ({})", op.id),
            )
        } else {
            write_line(
                &mut *ctx.io.stdout,
                format!("updated {resolved_bundle} ({})", op.id),
            )
        }
    })
}
