//! Dispatch for hidden `sw-machined internal ...` subcommands.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use clap::ArgMatches;
use sw_machined_core::fs::{read_regular_bounded, sha256_hex};
use sw_machined_core::protocol::DEFAULT_STATE_DIR;
use sw_machined_drivers::{capture_boot_output, record_vmm_exit, run_vmm};
use sw_machined_guest::{
    ArchiveLimits, FileMetadata, receive_file, receive_tree, send_file, send_tree,
};

use crate::cli::Ctx;
use crate::dispatch_runtime::required_arg;
use crate::output::{write_line, write_structured};
use crate::role;
use crate::verify_bin::{BinaryKind, verify_binary};

/// Dispatches hidden `internal` subcommands.
pub(crate) fn dispatch(m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    match m.subcommand() {
        Some(("machined", sub)) => cmd_machined(sub),
        Some(("host-role", sub)) => cmd_host_role(sub, ctx),
        Some(("vmm-launch", sub)) => {
            let state_dir = sub
                .get_one::<String>("state-dir")
                .map_or(DEFAULT_STATE_DIR, String::as_str);
            let id = required_arg(sub, "id")?;
            run_vmm(Path::new(state_dir), id)?;
            Ok(())
        }
        Some(("vmm-console", _)) => {
            capture_boot_output()?;
            Ok(())
        }
        Some(("vmm-exit", sub)) => {
            let state_dir = sub
                .get_one::<String>("state-dir")
                .map_or(DEFAULT_STATE_DIR, String::as_str);
            let id = required_arg(sub, "id")?;
            record_vmm_exit(Path::new(state_dir), id)?;
            Ok(())
        }
        Some(("verify-release-binary", sub)) => cmd_verify_bin(sub, BinaryKind::RuntimeBinary),
        Some(("verify-bootstrap-receiver", sub)) => {
            cmd_verify_bin(sub, BinaryKind::BootstrapReceiver)
        }
        Some(("verify-release-guest-agent", sub)) => cmd_verify_bin(sub, BinaryKind::GuestAgent),
        Some(("receive-file", sub)) => cmd_receive(sub, false, ctx),
        Some(("receive-directory", sub)) => cmd_receive(sub, true, ctx),
        Some(("send-file", sub)) => cmd_send(sub, false, ctx),
        Some(("send-directory", sub)) => cmd_send(sub, true, ctx),
        Some(("guest-exec", sub)) => crate::guest_cli::cmd_internal_guest_exec(sub, ctx),
        Some(("inspect-build-work", sub)) => cmd_inspect_build_work(sub, ctx),
        Some(("inspect-sealing-inputs", sub)) => cmd_inspect_sealing(sub, ctx),
        Some(("verify-sealing-data", sub)) => cmd_verify_sealing(sub, ctx),
        Some(("materialize-base-inputs", sub)) => cmd_materialize_base_inputs(sub, ctx),
        Some(("provision-base-build", sub)) => cmd_provision_base_build(sub, ctx),
        Some(("execute-public-base-build", sub)) => cmd_execute_public_base_build(sub, ctx),
        Some(("provision-base-data", sub)) => cmd_provision_base_data(sub, ctx),
        Some(("inspect-public-data-inputs", sub)) => cmd_inspect_public_data_inputs(sub, ctx),
        Some(("provision-public-base-data", sub)) => cmd_provision_public_base_data(sub, ctx),
        Some(("execute-public-base-data", sub)) => cmd_execute_public_base_data(sub, ctx),
        Some(("probe-application-clone", sub)) => cmd_probe_application_clone(sub, ctx),
        Some(("prepare-application-builder", sub)) => cmd_prepare_application_builder(sub, ctx),
        _ => bail!("missing internal subcommand"),
    }
}

fn cmd_machined(sub: &ArgMatches) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            sub,
            std::marker::PhantomData::<sw_machined_server::ServeOptions>,
        );
        bail!("the Forge host runtime must run as a Linux system service");
    }
    #[cfg(target_os = "linux")]
    {
        use sw_machined_core::protocol::{ADMIN_GROUP, DEFAULT_SOCKET};

        if !rustix::process::geteuid().is_root() {
            bail!("the Forge host runtime must run as a Linux system service");
        }
        let state_dir = PathBuf::from(
            sub.get_one::<String>("state-dir")
                .map_or(DEFAULT_STATE_DIR, String::as_str),
        );
        let socket = PathBuf::from(
            sub.get_one::<String>("socket")
                .map_or(DEFAULT_SOCKET, String::as_str),
        );
        let group_id = lookup_group_gid(Path::new("/etc/group"), ADMIN_GROUP).map_err(|err| {
            anyhow::anyhow!("runtime administration group {ADMIN_GROUP} is not configured: {err}")
        })?;
        sw_machined_server::check_host_mount_namespace()?;
        sw_machined_core::security::protect_process()?;

        let options = sw_machined_server::ServeOptions {
            state_dir,
            socket,
            group_id,
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let serve_fut = sw_machined_server::serve(options, rx);
            tokio::pin!(serve_fut);

            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let result = tokio::select! {
                res = &mut serve_fut => res,
                _ = tokio::signal::ctrl_c() => {
                    let _ = tx.send(());
                    serve_fut.await
                }
                _ = sigterm.recv() => {
                    let _ = tx.send(());
                    serve_fut.await
                }
            };
            result.map_err(anyhow::Error::from)
        })
    }
}

/// Safe pure-Rust `/etc/group` lookup returning the numeric GID for `group_name`.
#[cfg(target_os = "linux")]
pub(crate) fn lookup_group_gid(path: &Path, group_name: &str) -> Result<u32> {
    let raw = read_regular_bounded(path, 1 << 20)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow::anyhow!("{} is not valid UTF-8", path.display()))?;
    parse_group_gid(text, group_name)
}

/// Parses `/etc/group` formatted text for `group_name`'s numeric GID.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_group_gid(text: &str, group_name: &str) -> Result<u32> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        let _password = fields.next();
        let Some(gid_str) = fields.next() else {
            continue;
        };
        if name == group_name {
            return gid_str
                .parse::<u32>()
                .map_err(|err| anyhow::anyhow!("invalid GID {gid_str:?} for {group_name}: {err}"));
        }
    }
    bail!("group {group_name:?} not found")
}

fn cmd_host_role(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    if sub.get_flag("apply") {
        role::install_host_marker()?;
        return write_line(
            ctx.stdout,
            &format!("Explicit host role is ready at {}", role::MARKER_PATH),
        );
    }
    let present = role::inspect_host_marker()?;
    write_line(
        ctx.stdout,
        &format!(
            "Host role marker: {} (present: {present}; installation preserves an existing valid host marker)",
            role::MARKER_PATH
        ),
    )
}

fn cmd_verify_bin(sub: &ArgMatches, kind: BinaryKind) -> Result<()> {
    let path = required_arg(sub, "path")?;
    let platform = sub
        .get_one::<String>("platform")
        .map(String::as_str)
        .unwrap_or("");
    let _ = verify_binary(Path::new(path), platform, kind)?;
    Ok(())
}

fn parse_octal_mode(value: &str) -> Result<u32> {
    let mode = u32::from_str_radix(value, 8).map_err(|_| {
        anyhow::anyhow!("file mode must contain only octal permission bits from 0000 to 0777")
    })?;
    if mode > 0o777 {
        bail!("file mode must contain only octal permission bits from 0000 to 0777");
    }
    Ok(mode)
}

fn current_home() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .ok_or_else(|| anyhow::anyhow!("HOME environment variable is required"))?;
    Ok(PathBuf::from(home))
}

fn cmd_receive(sub: &ArgMatches, directory: bool, ctx: &mut Ctx<'_>) -> Result<()> {
    let target = required_arg(sub, "path")?;
    let size_raw = sub
        .get_one::<String>("size")
        .map_or("-1", String::as_str)
        .parse::<i64>()?;
    if size_raw < 0 {
        bail!("--size must be a non-negative byte count");
    }
    let sha256 = sub
        .get_one::<String>("sha256")
        .map(String::as_str)
        .unwrap_or("");
    let mode = parse_octal_mode(
        sub.get_one::<String>("mode")
            .map(String::as_str)
            .unwrap_or(if directory { "0700" } else { "0600" }),
    )?;
    let meta = FileMetadata {
        size: size_raw as u64,
        sha256: sha256.to_owned(),
        mode,
    };
    let home = current_home()?;
    if directory {
        receive_tree(
            &home,
            Path::new(target),
            &meta,
            &mut ctx.stdin,
            &ArchiveLimits::default(),
        )?;
    } else {
        receive_file(&home, Path::new(target), &meta, &mut ctx.stdin)?;
    }
    Ok(())
}

fn cmd_send(sub: &ArgMatches, directory: bool, ctx: &mut Ctx<'_>) -> Result<()> {
    let target = required_arg(sub, "path")?;
    let home = current_home()?;
    if directory {
        let _ = send_tree(
            &home,
            Path::new(target),
            &mut ctx.stdout,
            &ArchiveLimits::default(),
        )?;
    } else {
        let _ = send_file(&home, Path::new(target), &mut ctx.stdout)?;
    }
    Ok(())
}

fn read_manifest_bytes(op: &str, sub: &ArgMatches) -> Result<Vec<u8>> {
    let manifest_path = sub
        .get_one::<String>("manifest")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("{op} requires --manifest"))?;
    Ok(read_regular_bounded(&manifest_path, 1 << 20)?)
}

fn companion_sha256(sub: &ArgMatches) -> Result<String> {
    let path = match sub.try_get_one::<String>("companion").ok().flatten() {
        Some(p) => PathBuf::from(p),
        None => std::env::current_exe()?,
    };
    let bytes = read_regular_bounded(&path, 256 << 20)?;
    Ok(sha256_hex(&bytes))
}

fn cmd_inspect_build_work(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let dir = sub
        .get_one::<String>("dir")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("inspect-build-work requires --dir"))?;
    let raw = read_regular_bounded(&dir.join("manifest.json"), 1 << 20)?;
    let manifest: sw_machined_base::BuildWorkManifest = serde_json::from_slice(&raw)?;
    let verifier_sha256 = companion_sha256(sub)?;
    let result = sw_machined_base::inspect_build_work(&manifest, &verifier_sha256)?;
    write_structured(ctx.stdout, ctx.format, &result)
}

fn cmd_inspect_sealing(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("inspect-sealing-inputs", sub)?;
    let inputs: sw_machined_base::SealingInputs = serde_json::from_slice(&raw)?;
    let result = sw_machined_base::inspect_sealing_inputs(&inputs)?;
    write_structured(ctx.stdout, ctx.format, &result)
}

fn cmd_verify_sealing(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("verify-sealing-data", sub)?;
    #[derive(serde::Deserialize)]
    struct Bundle {
        inputs: sw_machined_base::SealingInputs,
        manifest: sw_machined_base::SealingManifest,
        receipt: sw_machined_base::SealingReceipt,
    }
    let bundle: Bundle = serde_json::from_slice(&raw)?;
    let receipt =
        sw_machined_base::verify_sealing_data(&bundle.inputs, &bundle.manifest, &bundle.receipt)?;
    write_structured(ctx.stdout, ctx.format, &receipt)
}

fn cmd_materialize_base_inputs(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("materialize-base-inputs", sub)?;
    #[derive(serde::Deserialize)]
    struct Bundle {
        manifest_bytes: Vec<u8>,
        expected_sha256: String,
        inputs: sw_machined_base::BaseBuildInputs,
    }
    let bundle: Bundle = serde_json::from_slice(&raw)?;
    let manifest = sw_machined_base::verify_input_manifest(
        &bundle.manifest_bytes,
        &bundle.expected_sha256,
        &bundle.inputs,
    )?;
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({
            "operation": "materialize-base-inputs",
            "verified": true,
            "files": manifest.files.len(),
        }),
    )
}

fn cmd_provision_base_build(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("provision-base-build", sub)?;
    #[derive(serde::Deserialize)]
    struct Bundle {
        inputs: sw_machined_base::BaseBuildInputs,
        plan: sw_machined_base::BaseBuildPlan,
    }
    let bundle: Bundle = serde_json::from_slice(&raw)?;
    let inputs_sha256 = bundle.inputs.digest()?;
    bundle.plan.validate()?;
    let plan_sha256 = bundle.plan.digest()?;
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({
            "operation": "provision-base-build",
            "verified": true,
            "inputs_sha256": inputs_sha256,
            "plan_sha256": plan_sha256,
        }),
    )
}

fn cmd_execute_public_base_build(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("execute-public-base-build", sub)?;
    #[derive(serde::Deserialize)]
    struct Bundle {
        inputs: sw_machined_base::BuildWorkInputs,
        manifest: sw_machined_base::BuildWorkManifest,
    }
    let bundle: Bundle = serde_json::from_slice(&raw)?;
    let verifier_sha256 = companion_sha256(sub)?;
    let review =
        sw_machined_base::review_build_work(&bundle.inputs, &bundle.manifest, &verifier_sha256)?;
    write_structured(ctx.stdout, ctx.format, &review)
}

fn cmd_provision_base_data(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("provision-base-data", sub)?;
    let inputs: sw_machined_base::BaseDataInputs = serde_json::from_slice(&raw)?;
    let plan = sw_machined_base::BaseDataPlan::new(inputs)?;
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({
            "operation": "provision-base-data",
            "verified": true,
            "plan_sha256": plan.plan_sha256,
        }),
    )
}

fn cmd_inspect_public_data_inputs(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("inspect-public-data-inputs", sub)?;
    let inputs: sw_machined_base::BaseDataInputs = serde_json::from_slice(&raw)?;
    let verifier_sha256 = companion_sha256(sub)?;
    inputs.validate()?;
    if inputs.companion_sha256 != verifier_sha256 {
        bail!("public data inputs companion_sha256 differs from companion executable digest");
    }
    let plan = sw_machined_base::BaseDataPlan::new(inputs)?;
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({
            "operation": "inspect-public-data-inputs",
            "verified": true,
            "plan_sha256": plan.plan_sha256,
            "companion_sha256": verifier_sha256,
        }),
    )
}

fn cmd_provision_public_base_data(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("provision-public-base-data", sub)?;
    let plan: sw_machined_base::BaseDataPlan = serde_json::from_slice(&raw)?;
    plan.validate()?;
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({
            "operation": "provision-public-base-data",
            "verified": true,
            "plan_sha256": plan.plan_sha256,
            "delivery_mode": plan.inputs.delivery_mode,
        }),
    )
}

fn cmd_execute_public_base_data(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("execute-public-base-data", sub)?;
    #[derive(serde::Deserialize)]
    struct Bundle {
        plan: sw_machined_base::BaseDataPlan,
        fetch: sw_machined_base::DataFetchResult,
    }
    let bundle: Bundle = serde_json::from_slice(&raw)?;
    bundle.plan.validate()?;
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({
            "operation": "execute-public-base-data",
            "verified": true,
            "plan_sha256": bundle.plan.plan_sha256,
            "tables": bundle.fetch.tables.len(),
            "tenant": bundle.fetch.tenant,
        }),
    )
}

fn cmd_probe_application_clone(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("probe-application-clone", sub)?;
    #[derive(serde::Deserialize)]
    struct Bundle {
        challenge: sw_machined_base::ProbeChallenge,
        envelope: sw_machined_base::InspectionEnvelope,
        spec: sw_machined_base::ProbeSpec,
        receipt: sw_machined_base::ProbeReceipt,
    }
    let bundle: Bundle = serde_json::from_slice(&raw)?;
    bundle.challenge.validate()?;
    sw_machined_base::verify_probe_receipt(&bundle.envelope, &bundle.spec, &bundle.receipt)?;
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({
            "operation": "probe-application-clone",
            "verified": true,
            "challenge_id": bundle.challenge.plan_id,
            "volumes": bundle.receipt.volumes.len(),
        }),
    )
}

fn cmd_prepare_application_builder(sub: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let raw = read_manifest_bytes("prepare-application-builder", sub)?;
    let inputs: sw_machined_base::SealingInputs = serde_json::from_slice(&raw)?;
    let review = sw_machined_base::inspect_sealing_inputs(&inputs)?;
    write_structured(
        ctx.stdout,
        ctx.format,
        &serde_json::json!({
            "operation": "prepare-application-builder",
            "verified": true,
            "sealing_sha256": review.sealing_sha256,
            "machine_id": review.machine_id,
            "root_id": review.root_id,
        }),
    )
}
