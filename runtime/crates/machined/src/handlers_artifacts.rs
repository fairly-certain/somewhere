//! Artifact bundle packing, verification, and streaming import handlers for `sw-machined`.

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
use sw_machined_core::host::image;
use tar::{Builder as TarBuilder, EntryType, Header};

use crate::cli::{Ctx, get_and_print, post_and_print, read_json_body, required_arg, socket_of};
use crate::output::write_structured;

pub(crate) fn cmd_import_artifact(
    m: &ArgMatches,
    ctx: &mut Ctx<'_>,
    kind: image::ArtifactKind,
) -> Result<()> {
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

pub(crate) fn cmd_verify_bundle(
    m: &ArgMatches,
    ctx: &mut Ctx<'_>,
    kind: image::ArtifactKind,
) -> Result<()> {
    let dir = required_arg(m, "dir")?;
    let expected = m.get_one::<String>("digest").map(String::as_str);
    let desc = image::verify_bundle_dir(Path::new(dir), kind, expected)?;
    write_structured(ctx.stdout, ctx.format, &desc)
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
    let mut tar = TarBuilder::new(GzEncoder::new(writer, Compression::default()));
    let mut stack: Vec<(PathBuf, String)> = vec![(root_dir.to_path_buf(), String::new())];
    while let Some((abs_dir, rel_dir)) = stack.pop() {
        let mut names = Vec::new();
        for entry in fs::read_dir(&abs_dir)? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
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
            let mut header = Header::new_gnu();
            header.set_mode(mode & 0o777);
            header.set_mtime(0);
            if ft.is_dir() {
                header.set_entry_type(EntryType::Directory);
                header.set_size(0);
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
                header.set_entry_type(EntryType::Regular);
                header.set_size(meta.len());
                header.set_cksum();
                tar.append_data(&mut header, &rel, File::open(&abs)?)?;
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
    Ok(tar.into_inner()?.finish()?.buf)
}

pub(crate) fn cmd_storage(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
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

pub(crate) fn cmd_network(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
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

/// Handles `sw-machined machine base <status|history|rollback>`.
pub(crate) fn cmd_machine_base(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("base freshness and generation rollback require the local Firecracker host");
    }
    let client = Client::new(sw_machined_core::protocol::DEFAULT_SOCKET);
    match m.subcommand() {
        Some(("status", _)) => {
            let val: serde_json::Value = client.get_json("/v1/application-base")?;
            write_structured(ctx.stdout, ctx.format, &val)
        }
        Some(("history", _)) => {
            let val: serde_json::Value = client.get_json("/v1/base-generations")?;
            write_structured(ctx.stdout, ctx.format, &val)
        }
        Some(("rollback", sub)) => {
            let gen_id = required_arg(sub, "generation-id")?;
            bail!("generation rollback to {gen_id} requires an active local base selection store")
        }
        _ => bail!("missing machine base subcommand"),
    }
}
