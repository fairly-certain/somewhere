//! Staging and validation helpers for `FirecrackerLaunchDriver::prepare_attempt`.

use std::fs;
use std::io::{self, ErrorKind, Write as _};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::FileTypeExt as _;

use serde_json::{Value, json};
use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::fs::{open_private_file, read_regular_bounded, rename_atomic};
use sw_machined_core::wire::{BootLogRecord, ExitStatusRecord, LaunchAttempt, LaunchReviewRecord};

use crate::traits::{BOOT_LOG_LIMIT_BYTES, JAIL_VSOCK_SOCKET_NAME, valid_hex_id, valid_sha256};

/// Stages a regular non-empty file via hardlink, falling back to copy on EXDEV.
pub(crate) fn stage_file(src: &Path, dst: &Path, label: &str) -> CoreResult<()> {
    let meta = fs::metadata(src).map_err(|err| {
        CoreError::fs(
            "SW_LAUNCH_STAGE",
            format!("stat {label} {}: {err}", src.display()),
        )
    })?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(CoreError::invalid(
            "SW_LAUNCH_STAGE",
            format!("{label} {} is missing or empty", src.display()),
        ));
    }
    if dst.exists() {
        let existing = fs::metadata(dst).map_err(|err| {
            CoreError::fs("SW_LAUNCH_STAGE", format!("stat staged {label}: {err}"))
        })?;
        if existing.is_file() && existing.len() == meta.len() {
            return Ok(());
        }
        fs::remove_file(dst).map_err(|err| {
            CoreError::fs("SW_LAUNCH_STAGE", format!("remove stale {label}: {err}"))
        })?;
    }
    match fs::hard_link(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::CrossesDevices || err.raw_os_error() == Some(18) => {
            let tmp_dst = dst.with_extension("staging");
            let mut reader = fs::File::open(src).map_err(|e| {
                CoreError::fs(
                    "SW_LAUNCH_STAGE",
                    format!("open {label} {}: {e}", src.display()),
                )
            })?;
            let mut writer = open_private_file(&tmp_dst, 0o400, true, false)?;
            io::copy(&mut reader, &mut writer)
                .and_then(|_| writer.flush())
                .and_then(|()| writer.sync_all())
                .map_err(|e| {
                    CoreError::fs(
                        "SW_LAUNCH_STAGE",
                        format!("copy {label} {}: {e}", src.display()),
                    )
                })?;
            drop(writer);
            rename_atomic(&tmp_dst, dst)
        }
        Err(err) => Err(CoreError::fs(
            "SW_LAUNCH_STAGE",
            format!("link {label} {} -> {}: {err}", src.display(), dst.display()),
        )),
    }
}

/// Stages kernel and Firecracker binaries from `artifacts/objects/...` into `jail`.
pub(crate) fn stage_artifacts(
    state_dir: &Path,
    jail: &Path,
    plan: &LaunchReviewRecord,
) -> CoreResult<()> {
    if let Some(kernel) = &plan.kernel {
        if !valid_sha256(&kernel.manifest_sha256) {
            return Err(CoreError::invalid(
                "SW_LAUNCH_KERNEL",
                "invalid kernel manifest SHA-256",
            ));
        }
        let src = state_dir
            .join("artifacts")
            .join("objects")
            .join("kernel")
            .join(&kernel.manifest_sha256)
            .join("kernel");
        stage_file(&src, &jail.join("kernel"), "kernel")?;
    } else if !jail.join("kernel").is_file() {
        return Err(CoreError::invalid(
            "SW_LAUNCH_KERNEL",
            "launch plan is missing kernel artifact and jail has no staged kernel",
        ));
    }

    if let Some(vmm) = &plan.vmm {
        if !valid_sha256(&vmm.manifest_sha256) {
            return Err(CoreError::invalid(
                "SW_LAUNCH_VMM",
                "invalid VMM manifest SHA-256",
            ));
        }
        let src = state_dir
            .join("artifacts")
            .join("objects")
            .join("vmm")
            .join(&vmm.manifest_sha256)
            .join("firecracker");
        stage_file(&src, &jail.join("firecracker"), "firecracker")?;
    }
    Ok(())
}

/// Verifies that `<zvol_dev_root>/<pool>/machines/<vol_id>` exists as a block device or regular file.
pub(crate) fn verify_drive_device(
    zvol_dev_root: &Path,
    pool: &str,
    vol_id: &str,
    label: &str,
) -> CoreResult<PathBuf> {
    if !valid_hex_id(vol_id) {
        return Err(CoreError::invalid(
            "SW_LAUNCH_DRIVE",
            format!("invalid {label} volume id {vol_id}"),
        ));
    }
    let dev_path = zvol_dev_root.join(pool).join("machines").join(vol_id);
    let meta = fs::metadata(&dev_path).map_err(|err| {
        CoreError::fs(
            "SW_LAUNCH_DRIVE",
            format!("missing {label} device {}: {err}", dev_path.display()),
        )
    })?;
    #[cfg(unix)]
    let ok = meta.file_type().is_block_device() || meta.is_file();
    #[cfg(not(unix))]
    let ok = meta.is_file();
    if !ok {
        return Err(CoreError::invalid(
            "SW_LAUNCH_DRIVE",
            format!(
                "{label} device {} is not a block device",
                dev_path.display()
            ),
        ));
    }
    Ok(dev_path)
}

/// Verifies root and extra data drives exist, then validates or synthesizes Firecracker `boot.json`.
pub(crate) fn build_or_validate_boot_config(
    plan: &LaunchReviewRecord,
    attempt: &LaunchAttempt,
    zvol_dev_root: &Path,
    pool: &str,
) -> CoreResult<Value> {
    let mut data_drives = Vec::new();
    if let Some(root) = &plan.root {
        let _ = verify_drive_device(zvol_dev_root, pool, &root.id, "root")?;
    }
    if let Some(layout) = &plan.storage_layout {
        let mut idx = 0usize;
        for vol in &layout.storage.volumes {
            if vol.role == "root" {
                let _ = verify_drive_device(zvol_dev_root, pool, &vol.id, "root")?;
                continue;
            }
            let _ = verify_drive_device(zvol_dev_root, pool, &vol.id, "data")?;
            let letter = (b'b' + (idx as u8)) as char;
            idx += 1;
            data_drives.push(json!({
                "drive_id": format!("data_{}", vol.id),
                "path_on_host": format!("/vd{letter}"),
                "is_root_device": false,
                "is_read_only": false,
            }));
        }
    }

    if let Some(existing) = &plan.boot_config {
        validate_boot_config(existing)?;
        return Ok(existing.clone());
    }

    let mut boot_args =
        "console=ttyS0 reboot=k panic=1 pci=off 8250.nr_uarts=0 i8042.nopnp root=/dev/vda rw init=/sbin/init"
            .to_owned();
    if plan.spec.guest_identity == Some(1) {
        let root_id = plan.root.as_ref().map(|r| r.id.as_str()).unwrap_or("");
        let root_guid = plan
            .root
            .as_ref()
            .and_then(|r| r.guid.as_deref())
            .unwrap_or("");
        boot_args.push_str(&format!(
            " sw.identity=1 sw.machine={} sw.root={root_id} sw.guid={root_guid} sw.name={}",
            attempt.machine_id, plan.spec.name
        ));
    }

    let mut drives = vec![json!({
        "drive_id": "rootfs",
        "path_on_host": "/vda",
        "is_root_device": true,
        "is_read_only": false,
    })];
    drives.extend(data_drives);

    let mut cfg = json!({
        "boot-source": {
            "kernel_image_path": "/kernel",
            "boot_args": boot_args,
        },
        "machine-config": {
            "vcpu_count": plan.spec.cpus,
            "mem_size_mib": plan.spec.memory_mib,
            "smt": false,
        },
        "drives": drives,
        "vsock": {
            "guest_cid": 3,
            "uds_path": format!("/{JAIL_VSOCK_SOCKET_NAME}"),
        },
        "entropy": {},
    });

    if let Some(net) = &plan.network {
        if let Some(ifaces) = net
            .get("network_interfaces")
            .or_else(|| net.get("interfaces"))
        {
            cfg["network-interfaces"] = ifaces.clone();
        } else if let (Some(tap), Some(mac)) = (
            net.get("tap").and_then(Value::as_str),
            net.get("mac").and_then(Value::as_str),
        ) {
            cfg["network-interfaces"] = json!([{
                "iface_id": "eth0",
                "host_dev_name": tap,
                "guest_mac": mac,
            }]);
        }
    }
    validate_boot_config(&cfg)?;
    Ok(cfg)
}

fn validate_boot_config(cfg: &Value) -> CoreResult<()> {
    let kernel_path = cfg
        .get("boot-source")
        .and_then(|b| b.get("kernel_image_path"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if kernel_path.is_empty() {
        return Err(CoreError::invalid(
            "SW_LAUNCH_CONFIG",
            "boot.json boot-source.kernel_image_path must be non-empty",
        ));
    }
    let has_root = cfg
        .get("drives")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|d| {
                d.get("is_root_device").and_then(Value::as_bool) == Some(true)
                    && d.get("path_on_host")
                        .and_then(Value::as_str)
                        .is_some_and(|p| !p.is_empty())
            })
        });
    if !has_root {
        return Err(CoreError::invalid(
            "SW_LAUNCH_CONFIG",
            "boot.json must contain a root drive with non-empty path_on_host",
        ));
    }
    Ok(())
}

/// Reads the bounded guest console boot log recorded for an attempt.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn read_boot_log(
    attempt_dir: &Path,
    attempt: &LaunchAttempt,
) -> CoreResult<BootLogRecord> {
    let mut record = BootLogRecord {
        attempt_id: attempt.id.clone(),
        machine_id: attempt.machine_id.clone(),
        available: false,
        limit_bytes: BOOT_LOG_LIMIT_BYTES,
        truncated: false,
        capture_state: "unavailable".to_owned(),
        data: Vec::new(),
    };
    let log_path = attempt_dir.join("console.log");
    if !log_path.exists() {
        return Ok(record);
    }
    let limit = BOOT_LOG_LIMIT_BYTES as usize;
    let state = read_regular_bounded(&attempt_dir.join("console.status"), 2)
        .ok()
        .map(|b| match b.first().copied() {
            Some(1) => "finished",
            Some(2) => "io-error",
            _ => "open-or-interrupted",
        })
        .unwrap_or("open-or-interrupted");
    let bytes = read_regular_bounded(&log_path, limit + 1)?;
    record.available = true;
    record.truncated = bytes.len() > limit;
    record.data = bytes[..bytes.len().min(limit)].to_vec();
    record.capture_state = state.to_owned();
    Ok(record)
}

/// Reads the structured VMM exit status written by `vmm-exit`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn read_exit_status(
    attempt_dir: &Path,
    attempt: &LaunchAttempt,
) -> CoreResult<ExitStatusRecord> {
    let path = attempt_dir.join("exit.json");
    if !path.exists() {
        return Ok(ExitStatusRecord {
            attempt_id: attempt.id.clone(),
            machine_id: attempt.machine_id.clone(),
            available: false,
            host_boot_id: None,
            invocation_id: None,
            result: None,
            code: None,
            status: None,
        });
    }
    Ok(serde_json::from_slice(&read_regular_bounded(&path, 4096)?)?)
}
