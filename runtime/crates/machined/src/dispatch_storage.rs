//! Dispatch for storage, disk generations, network, checkpoints, captures,
//! destruction/cleanup, and artifact/image/kernel/VMM commands.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Result, bail};
use clap::ArgMatches;
use flate2::Compression;
use flate2::write::GzEncoder;
use sw_machined_core::client::{Client, MAX_STREAM_REQUEST_SIZE};
use sw_machined_core::fs::read_regular_bounded;
use sw_machined_core::host::{image, vmm};
use tar::{Builder as TarBuilder, EntryType, Header};

use crate::cli::{Ctx, get_and_print, post_and_print, read_json_body, socket_of};
use crate::dispatch_runtime::required_arg;
use crate::output::write_structured;

/// Handles storage, network, checkpoints, captures, cleanup, and artifact commands.
pub(crate) fn try_dispatch(name: &str, m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<bool> {
    match name {
        "builder-storage" => {
            let body = read_json_body(m, ctx.stdin)?;
            post_and_print(socket_of(m), "/v1/builder-storage", &body, ctx)?;
        }
        "storage" => cmd_storage(m, ctx)?,
        "persistent-storage" => {
            let id = required_arg(m, "id")?;
            get_and_print(
                socket_of(m),
                &format!("/v1/machines/{id}/persistent-storage"),
                ctx,
            )?;
        }
        "prepare-disk" => machine_post(m, ctx, "root-disk")?,
        "disks" => get_and_print(socket_of(m), "/v1/disks", ctx)?,
        "prepare-data-volume" => machine_post(m, ctx, "data-volumes")?,
        "data-volumes" => get_and_print(socket_of(m), "/v1/data-volumes", ctx)?,
        "publish-storage-layout" => machine_post(m, ctx, "storage-layouts")?,
        "storage-layouts" => get_and_print(socket_of(m), "/v1/storage-layouts", ctx)?,
        "storage-head" => {
            let id = required_arg(m, "id")?;
            get_and_print(
                socket_of(m),
                &format!("/v1/machines/{id}/storage-head"),
                ctx,
            )?;
        }
        "checkpoint-storage" => machine_post(m, ctx, "disk-generations")?,
        "disk-generations" => get_and_print(socket_of(m), "/v1/disk-generations", ctx)?,
        "generation-liveness" => get_and_print(socket_of(m), "/v1/disk-generation-liveness", ctx)?,
        "clone-disk-generation" => {
            let id = required_arg(m, "id")?;
            let mut body = read_json_body(m, ctx.stdin)?;
            if let Some(obj) = body.as_object_mut() {
                obj.entry("generation_id".to_owned())
                    .or_insert_with(|| serde_json::Value::String(id.to_owned()));
            }
            post_and_print(socket_of(m), "/v1/generation-clones", &body, ctx)?;
        }
        "review-generation-retirement" => {
            let id = required_arg(m, "id")?;
            get_and_print(
                socket_of(m),
                &format!("/v1/disk-generations/{id}/retirement-review"),
                ctx,
            )?;
        }
        "generation-retirements" => {
            get_and_print(socket_of(m), "/v1/generation-retirements", ctx)?;
        }
        "retire-disk-generation" => resource_post(m, ctx, "disk-generations", "retirement")?,
        "cancel-generation-retirement" => {
            resource_post(m, ctx, "generation-retirements", "cancel")?;
        }
        "network" => cmd_network(m, ctx)?,
        "prepare-network" => machine_post(m, ctx, "network-lease")?,
        "root-checkpoints" => get_and_print(socket_of(m), "/v1/root-checkpoints", ctx)?,
        "create-root-checkpoint" => machine_post(m, ctx, "root-checkpoints")?,
        "restore-root" => machine_post(m, ctx, "root-restores")?,
        "root-restores" => get_and_print(socket_of(m), "/v1/root-restores", ctx)?,
        "abandon-root-restore" => resource_post(m, ctx, "root-restores", "abandon")?,
        "captures" => get_and_print(socket_of(m), "/v1/captures", ctx)?,
        "capture" => machine_post(m, ctx, "captures")?,
        "capture-restores" => get_and_print(socket_of(m), "/v1/capture-restores", ctx)?,
        "restore-capture" => resource_post(m, ctx, "captures", "restores")?,
        "retire-capture" => resource_post(m, ctx, "captures", "retirement")?,
        "destruction-reservations" => {
            get_and_print(socket_of(m), "/v1/machine-destruction-reservations", ctx)?;
        }
        "reserve-destruction" => machine_post(m, ctx, "destruction-reservations")?,
        "abandon-destruction" => {
            resource_post(m, ctx, "machine-destruction-reservations", "abandon")?;
        }
        "process-retirements" => {
            get_and_print(socket_of(m), "/v1/machine-process-retirements", ctx)?;
        }
        "retire-processes" => {
            let id = required_arg(m, "id")?;
            let mut body = read_json_body(m, ctx.stdin)?;
            if let Some(obj) = body.as_object_mut() {
                let force = m
                    .try_get_one::<bool>("force")
                    .ok()
                    .flatten()
                    .copied()
                    .unwrap_or(false);
                obj.insert("force".to_owned(), serde_json::Value::Bool(force));
            }
            post_and_print(
                socket_of(m),
                &format!("/v1/machine-destruction-reservations/{id}/retire-processes"),
                &body,
                ctx,
            )?;
        }
        "file-cleanups" => get_and_print(socket_of(m), "/v1/machine-file-cleanups", ctx)?,
        "cleanup-files" => resource_post(m, ctx, "machine-process-retirements", "file-cleanup")?,
        "network-cleanups" => get_and_print(socket_of(m), "/v1/machine-network-cleanups", ctx)?,
        "cleanup-network" => resource_post(m, ctx, "machine-file-cleanups", "network-cleanup")?,
        "storage-cleanups" => get_and_print(socket_of(m), "/v1/machine-storage-cleanups", ctx)?,
        "cleanup-storage" => {
            resource_post(m, ctx, "machine-network-cleanups", "storage-cleanup")?;
        }
        "account-cleanups" => get_and_print(socket_of(m), "/v1/machine-account-cleanups", ctx)?,
        "cleanup-account" => {
            resource_post(m, ctx, "machine-storage-cleanups", "account-cleanup")?;
        }
        "memory-cleanups" => get_and_print(socket_of(m), "/v1/machine-memory-cleanups", ctx)?,
        "machine-retirements" => get_and_print(socket_of(m), "/v1/machine-retirements", ctx)?,
        "retire-machine" => resource_post(m, ctx, "machine-account-cleanups", "retirement")?,
        "artifacts" => get_and_print(socket_of(m), "/v1/artifacts", ctx)?,
        "imports" => get_and_print(socket_of(m), "/v1/artifacts/imports", ctx)?,
        "import-image" => cmd_import_artifact(m, ctx, image::ArtifactKind::Image)?,
        "import-kernel" => cmd_import_artifact(m, ctx, image::ArtifactKind::Kernel)?,
        "import-vmm" => cmd_import_artifact(m, ctx, image::ArtifactKind::Vmm)?,
        "vmm-status" => get_and_print(socket_of(m), "/v1/runtime/vmm", ctx)?,
        "verify-vmm" => {
            let dir = required_arg(m, "dir")?;
            let report = vmm::verify_bundle_dir(Path::new(dir))?;
            write_structured(ctx.stdout, ctx.format, &report)?;
        }
        "verify-image" => cmd_verify_bundle(m, ctx, image::ArtifactKind::Image)?,
        "verify-kernel" => cmd_verify_bundle(m, ctx, image::ArtifactKind::Kernel)?,
        "prepare-vmm" => {
            let arch = m.get_one::<String>("arch").map(String::as_str).unwrap_or(
                match std::env::consts::ARCH {
                    "x86_64" => "amd64",
                    "aarch64" => "arm64",
                    other => other,
                },
            );
            let release = vmm::current_release(arch)?;
            write_structured(ctx.stdout, ctx.format, &release)?;
        }
        "build-image" | "build-kernel" => {
            bail!("{name} must be run with the Linux host build environment");
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn machine_post(m: &ArgMatches, ctx: &mut Ctx<'_>, suffix: &str) -> Result<()> {
    let id = required_arg(m, "id")?;
    let body = read_json_body(m, ctx.stdin)?;
    post_and_print(
        socket_of(m),
        &format!("/v1/machines/{id}/{suffix}"),
        &body,
        ctx,
    )
}

fn resource_post(m: &ArgMatches, ctx: &mut Ctx<'_>, collection: &str, suffix: &str) -> Result<()> {
    let id = required_arg(m, "id")?;
    let body = read_json_body(m, ctx.stdin)?;
    post_and_print(
        socket_of(m),
        &format!("/v1/{collection}/{id}/{suffix}"),
        &body,
        ctx,
    )
}

fn cmd_storage(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    match m.subcommand() {
        Some(("status", sub)) => get_and_print(socket_of(sub), "/v1/storage", ctx),
        Some(("init", sub)) => {
            let mut body = read_json_body(sub, ctx.stdin)?;
            if let Some(obj) = body.as_object_mut() {
                if let Some(cap) = sub.get_one::<String>("capacity-gib") {
                    obj.insert("capacity_gib".to_owned(), cap.parse::<u32>()?.into());
                }
                if let Some(quota) = sub.get_one::<String>("state-quota-gib") {
                    obj.insert("state_quota_gib".to_owned(), quota.parse::<u32>()?.into());
                }
                let missing_or_zero_quota = obj
                    .get("state_quota_gib")
                    .and_then(serde_json::Value::as_u64)
                    .is_none_or(|v| v == 0);
                if missing_or_zero_quota
                    && let Some(cap) = obj.get("capacity_gib").and_then(serde_json::Value::as_u64)
                {
                    obj.insert("state_quota_gib".to_owned(), (cap / 2).into());
                }
            }
            let endpoint = if sub.get_flag("apply") {
                "/v1/storage/initialise"
            } else {
                "/v1/storage/plan"
            };
            post_and_print(socket_of(sub), endpoint, &body, ctx)
        }
        _ => bail!("missing storage subcommand"),
    }
}

fn cmd_network(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    match m.subcommand() {
        Some(("status", sub)) => get_and_print(socket_of(sub), "/v1/network", ctx),
        Some(("init", sub)) => {
            let mut body = read_json_body(sub, ctx.stdin)?;
            if let Some(obj) = body.as_object_mut() {
                if let Some(subnet) = sub.get_one::<String>("subnet") {
                    obj.insert("subnet".to_owned(), subnet.clone().into());
                }
                if let Some(mtu) = sub.get_one::<String>("mtu") {
                    obj.insert("mtu".to_owned(), mtu.parse::<u32>()?.into());
                }
            }
            let endpoint = if sub.get_flag("apply") {
                "/v1/network/initialise"
            } else {
                "/v1/network/plan"
            };
            post_and_print(socket_of(sub), endpoint, &body, ctx)
        }
        Some(("services", sub)) => network_step(sub, ctx, "services"),
        Some(("firewall", sub)) => network_step(sub, ctx, "firewall"),
        Some(("resolver", sub)) => network_step(sub, ctx, "resolver"),
        _ => bail!("missing network subcommand"),
    }
}

fn network_step(sub: &ArgMatches, ctx: &mut Ctx<'_>, step: &str) -> Result<()> {
    if sub.get_flag("apply") {
        post_and_print(
            socket_of(sub),
            &format!("/v1/network/{step}"),
            &serde_json::json!({}),
            ctx,
        )
    } else {
        get_and_print(socket_of(sub), &format!("/v1/network/{step}/plan"), ctx)
    }
}

fn cmd_import_artifact(m: &ArgMatches, ctx: &mut Ctx<'_>, kind: image::ArtifactKind) -> Result<()> {
    let digest = required_arg(m, "digest")?;
    let dir = required_arg(m, "dir")?;
    let _desc = image::verify_bundle_dir(Path::new(dir), kind, Some(digest))?;
    let archive = pack_artifact_bundle_tar_gz(Path::new(dir), kind)?;
    let client = Client::new(socket_of(m));
    let endpoint = format!("/v1/artifacts/{}/{}", kind.as_str(), digest);
    let resp = client.post_raw_stream(
        &endpoint,
        "application/gzip",
        &archive,
        Some(Duration::from_secs(300)),
    )?;
    let val: serde_json::Value = serde_json::from_slice(&resp)?;
    write_structured(ctx.stdout, ctx.format, &val)
}

struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "packed artifact archive exceeds the 64 MiB streaming limit",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Packs a verified artifact bundle directory into a deterministic `.tar.gz` bounded by
/// [`MAX_STREAM_REQUEST_SIZE`], ensuring `manifest.json` matches `<kind>.json` verbatim
/// for `POST /v1/artifacts/{kind}/{digest}`.
fn pack_artifact_bundle_tar_gz(root_dir: &Path, kind: image::ArtifactKind) -> Result<Vec<u8>> {
    let root_meta = fs::symlink_metadata(root_dir)?;
    if !root_meta.is_dir() || (root_meta.permissions().mode() & 0o7000) != 0 {
        bail!("artifact source must be a real directory with ordinary permissions");
    }
    let manifest_name = kind.manifest_name();
    let manifest_bytes = read_regular_bounded(&root_dir.join(manifest_name), 1 << 20)?;
    let mut seen_manifest_json = false;

    let writer = BoundedVecWriter {
        buf: Vec::new(),
        limit: MAX_STREAM_REQUEST_SIZE,
    };
    let encoder = GzEncoder::new(writer, Compression::default());
    let mut tar = TarBuilder::new(encoder);

    let mut stack: Vec<(PathBuf, String)> = vec![(root_dir.to_path_buf(), String::new())];
    while let Some((abs_dir, rel_dir)) = stack.pop() {
        let mut names = Vec::new();
        for entry in fs::read_dir(&abs_dir)? {
            let entry = entry?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        let mut subdirs = Vec::new();
        for name in names {
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let abs = abs_dir.join(&name);
            let meta = fs::symlink_metadata(&abs)?;
            let ft = meta.file_type();
            let mode = meta.permissions().mode();
            if ft.is_symlink() || (mode & 0o7000) != 0 || (!ft.is_dir() && !ft.is_file()) {
                bail!("artifact bundle refuses symlink or non-regular entry: {rel}");
            }
            if ft.is_dir() {
                let mut header = Header::new_gnu();
                header.set_entry_type(EntryType::Directory);
                header.set_size(0);
                header.set_mode(mode & 0o777);
                header.set_mtime(0);
                header.set_cksum();
                tar.append_data(&mut header, &rel, io::empty())?;
                subdirs.push((abs, rel));
            } else {
                if rel == "manifest.json" {
                    let existing = read_regular_bounded(&abs, 1 << 20)?;
                    if existing != manifest_bytes {
                        bail!("artifact manifest.json differs from {manifest_name}");
                    }
                    seen_manifest_json = true;
                }
                let file_len = meta.len();
                let file = File::open(&abs)?;
                let mut header = Header::new_gnu();
                header.set_entry_type(EntryType::Regular);
                header.set_size(file_len);
                header.set_mode(mode & 0o777);
                header.set_mtime(0);
                header.set_cksum();
                tar.append_data(&mut header, &rel, file)?;
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    if !seen_manifest_json {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(manifest_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        tar.append_data(&mut header, "manifest.json", manifest_bytes.as_slice())?;
    }

    let encoder = tar.into_inner()?;
    let bounded = encoder.finish()?;
    Ok(bounded.buf)
}

fn cmd_verify_bundle(m: &ArgMatches, ctx: &mut Ctx<'_>, kind: image::ArtifactKind) -> Result<()> {
    let dir = required_arg(m, "dir")?;
    let expected = m.get_one::<String>("digest").map(String::as_str);
    let desc = image::verify_bundle_dir(Path::new(dir), kind, expected)?;
    write_structured(ctx.stdout, ctx.format, &desc)
}
