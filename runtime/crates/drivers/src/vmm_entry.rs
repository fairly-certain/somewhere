//! Standalone `sw-machined internal vmm-launch|vmm-console|vmm-exit` entrypoints.

use std::path::Path;

use sw_machined_core::error::CoreResult;

#[cfg(not(target_os = "linux"))]
use crate::traits::unsupported_linux;

/// Standalone entrypoint for `sw-machined internal vmm-launch --state-dir <dir> <attempt_id>`.
#[cfg(target_os = "linux")]
pub fn run_vmm(state_dir: &Path, attempt_id: &str) -> CoreResult<()> {
    use sw_machined_core::error::CoreError;
    use sw_machined_core::fs::read_regular_bounded;
    use sw_machined_core::process::{CommandRunner as _, CommandSpec, ExecRunner};

    use crate::traits::{
        JAIL_API_SOCKET_NAME, VmmInvocation, current_host_boot_id, first_stderr_reason,
        valid_boot_id, valid_hex_id, valid_sha256, vm_unit_name,
    };

    if rustix::process::geteuid().as_raw() != 0 {
        return Err(CoreError::invalid(
            "SW_VMM_PRIVILEGE",
            "VMM activation requires the system runtime",
        ));
    }
    if !valid_hex_id(attempt_id) {
        return Err(CoreError::invalid("SW_VMM_ID", "invalid attempt id"));
    }
    let attempt_dir = state_dir.join("j").join("firecracker").join(attempt_id);
    let raw = read_regular_bounded(&attempt_dir.join("launch.json"), 4096)?;
    let inv: VmmInvocation = serde_json::from_slice(&raw)?;
    if inv.attempt_id != attempt_id
        || !valid_hex_id(&inv.machine_id)
        || !valid_boot_id(&inv.host_boot_id)
        || !valid_sha256(&inv.vmm_sha256)
        || inv.uid == 0
        || inv.gid == 0
    {
        return Err(CoreError::invalid(
            "SW_VMM_INVOCATION",
            "launch.json failed validation",
        ));
    }
    if current_host_boot_id()? != inv.host_boot_id {
        return Err(CoreError::invalid(
            "SW_VMM_BOOT_ID",
            "host boot ID changed since launch was planned",
        ));
    }
    let vmm_dir = state_dir
        .join("artifacts")
        .join("objects")
        .join("vmm")
        .join(&inv.vmm_sha256);
    let jailer = vmm_dir.join("jailer");
    let firecracker = vmm_dir.join("firecracker");
    let unit = vm_unit_name(&inv.machine_id, &inv.attempt_id);
    let mut spec = CommandSpec::new(jailer.to_string_lossy().into_owned())
        .args([
            "--id",
            &inv.attempt_id,
            "--exec-file",
            &firecracker.to_string_lossy(),
            "--uid",
            &inv.uid.to_string(),
            "--gid",
            &inv.gid.to_string(),
            "--cgroup-version",
            "2",
            "--parent-cgroup",
            &format!("system.slice/{unit}"),
            "--chroot-base-dir",
            &state_dir.join("j").to_string_lossy(),
            "--new-pid-ns",
            "--",
            "--api-sock",
            &format!("/{JAIL_API_SOCKET_NAME}"),
        ])
        .env("LANG", "C")
        .env("LC_ALL", "C");
    if inv.resume_generation_id.is_none() {
        spec = spec.args(["--config-file", "/boot.json"]);
    }
    let out = ExecRunner.run(&spec)?;
    if !out.success {
        return Err(CoreError::process(
            "SW_VMM_JAILER",
            format!(
                "jailer exited with {}: {}",
                out.code,
                first_stderr_reason(&out.stderr)
            ),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn run_vmm(_state_dir: &Path, _attempt_id: &str) -> CoreResult<()> {
    unsupported_linux()
}

/// Standalone entrypoint for `sw-machined internal vmm-console`.
#[cfg(target_os = "linux")]
pub fn capture_boot_output() -> CoreResult<()> {
    use std::io::{Read as _, Write as _};
    use std::path::PathBuf;

    use sw_machined_core::error::CoreError;
    use sw_machined_core::fs::open_private_file;

    use crate::traits::BOOT_LOG_LIMIT_BYTES;

    if rustix::process::geteuid().as_raw() != 0 {
        return Err(CoreError::invalid(
            "SW_VMM_PRIVILEGE",
            "boot capture requires the system runtime",
        ));
    }
    let log_path =
        PathBuf::from(std::env::var_os("SW_CONSOLE_LOG").unwrap_or_else(|| "console.log".into()));
    let status_path = PathBuf::from(
        std::env::var_os("SW_CONSOLE_STATUS").unwrap_or_else(|| "console.status".into()),
    );
    let mut log = open_private_file(&log_path, 0o600, true, false)?;
    let mut status = open_private_file(&status_path, 0o600, true, false)?;
    let mut stdin = std::io::stdin().lock();
    let limit = BOOT_LOG_LIMIT_BYTES as u64;
    let mut limited = (&mut stdin).take(limit + 1);
    let write_res = std::io::copy(&mut limited, &mut log).and_then(|_| log.sync_all());
    let read_res = std::io::copy(&mut stdin, &mut std::io::sink());
    let state_byte = if write_res.is_ok() && read_res.is_ok() {
        1u8
    } else {
        2u8
    };
    status
        .write_all(&[state_byte])
        .and_then(|()| status.sync_all())
        .map_err(|err| CoreError::io("write console.status", err))?;
    write_res.map_err(|err| CoreError::io("write console.log", err))?;
    read_res.map_err(|err| CoreError::io("drain console stdin", err))?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn capture_boot_output() -> CoreResult<()> {
    unsupported_linux()
}

/// Standalone entrypoint for `sw-machined internal vmm-exit --state-dir <dir> <attempt_id>`.
#[cfg(target_os = "linux")]
pub fn record_vmm_exit(state_dir: &Path, attempt_id: &str) -> CoreResult<()> {
    use sw_machined_core::error::CoreError;
    use sw_machined_core::fs::{read_regular_bounded, write_atomic};
    use sw_machined_core::wire::ExitStatusRecord;

    use crate::traits::{VmmInvocation, valid_boot_id, valid_hex_id};

    if rustix::process::geteuid().as_raw() != 0 {
        return Err(CoreError::invalid(
            "SW_VMM_PRIVILEGE",
            "VM exit capture requires the system runtime",
        ));
    }
    if !valid_hex_id(attempt_id) {
        return Err(CoreError::invalid("SW_VMM_ID", "invalid attempt id"));
    }
    let attempt_dir = state_dir.join("j").join("firecracker").join(attempt_id);
    let raw = read_regular_bounded(&attempt_dir.join("launch.json"), 4096)?;
    let inv: VmmInvocation = serde_json::from_slice(&raw)?;
    if inv.attempt_id != attempt_id || !valid_boot_id(&inv.host_boot_id) {
        return Err(CoreError::invalid(
            "SW_VMM_INVOCATION",
            "launch.json failed validation",
        ));
    }
    let record = ExitStatusRecord {
        attempt_id: attempt_id.to_owned(),
        machine_id: inv.machine_id,
        available: true,
        host_boot_id: Some(inv.host_boot_id),
        invocation_id: std::env::var("INVOCATION_ID")
            .ok()
            .filter(|s| !s.is_empty()),
        result: std::env::var("SERVICE_RESULT")
            .ok()
            .filter(|s| !s.is_empty()),
        code: std::env::var("EXIT_CODE").ok().filter(|s| !s.is_empty()),
        status: std::env::var("EXIT_STATUS").ok().filter(|s| !s.is_empty()),
    };
    let bytes = serde_json::to_vec(&record)?;
    write_atomic(&attempt_dir.join("exit.json"), &bytes, 0o400, 0o700)
}

#[cfg(not(target_os = "linux"))]
pub fn record_vmm_exit(_state_dir: &Path, _attempt_id: &str) -> CoreResult<()> {
    unsupported_linux()
}
