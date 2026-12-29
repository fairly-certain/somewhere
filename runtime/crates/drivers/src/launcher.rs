//! Native Linux Firecracker VMM, jailer, and transient systemd unit launcher.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::fs::{ensure_dir, write_atomic};
use sw_machined_core::process::{CommandRunner, CommandSpec};
use sw_machined_core::wire::{
    BootLogRecord, ExitStatusRecord, LaunchAttempt, LaunchProcess, Machine,
};

use crate::guest_vsock;
use crate::launch_stage;
#[cfg(not(target_os = "linux"))]
use crate::traits::unsupported_linux;
use crate::traits::{
    DEFAULT_STORAGE_POOL, JAIL_VSOCK_SOCKET_NAME, LAUNCH_UNIT_DIRECTORY, LaunchDriver,
    SUPERVISOR_DIRECTORY, UnitObservation, VMM_OVERHEAD_MIB, VmmInvocation, current_host_boot_id,
    first_stderr_reason, jail_api_socket_path, jail_root_path, jail_vsock_socket_path,
    valid_hex_id, valid_launch_path, valid_pool_name, vm_unit_name,
};

pub use crate::vmm_entry::{capture_boot_output, record_vmm_exit, run_vmm};

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(30);
const VSOCK_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const VSOCK_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// Native Firecracker launcher delegating systemd operations via [`CommandRunner`].
#[derive(Debug, Clone)]
pub struct FirecrackerLaunchDriver {
    state_dir: PathBuf,
    unit_dir: PathBuf,
    zvol_dev_root: PathBuf,
    runner: Arc<dyn CommandRunner>,
}

impl FirecrackerLaunchDriver {
    /// Creates a new Firecracker launch driver rooted at `state_dir`.
    pub fn new(state_dir: impl Into<PathBuf>, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            state_dir: state_dir.into(),
            unit_dir: PathBuf::from(LAUNCH_UNIT_DIRECTORY),
            zvol_dev_root: PathBuf::from("/dev/zvol"),
            runner,
        }
    }

    /// Overrides the systemd unit directory (used in rootless unit tests).
    pub fn with_unit_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.unit_dir = dir.into();
        self
    }

    /// Overrides the `/dev/zvol` root directory (used in rootless unit tests).
    pub fn with_zvol_dev_root(mut self, dir: impl Into<PathBuf>) -> Self {
        self.zvol_dev_root = dir.into();
        self
    }

    /// Builds the Firecracker `boot.json` configuration document for `machine`.
    pub fn build_boot_config(machine: &Machine, root_id: &str, root_guid: &str) -> Value {
        let mut boot_args = if machine.architecture == "amd64" {
            "console=ttyS0 reboot=k panic=1 pci=off 8250.nr_uarts=0 i8042.nopnp root=/dev/vda rw init=/sbin/init"
                .to_owned()
        } else {
            "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init".to_owned()
        };
        if machine.spec.guest_identity == Some(1) {
            boot_args.push_str(&format!(
                " sw.identity=1 sw.machine={} sw.root={root_id} sw.guid={root_guid} sw.name={}",
                machine.id, machine.spec.name
            ));
        }
        json!({
            "boot-source": {
                "kernel_image_path": "/kernel",
                "boot_args": boot_args,
            },
            "machine-config": {
                "vcpu_count": machine.spec.cpus,
                "mem_size_mib": machine.spec.memory_mib,
                "smt": false,
            },
            "drives": [{
                "drive_id": "rootfs",
                "path_on_host": "/vda",
                "is_root_device": true,
                "is_read_only": false,
            }],
            "vsock": {
                "guest_cid": machine.vsock_cid,
                "uds_path": format!("/{JAIL_VSOCK_SOCKET_NAME}"),
            },
            "entropy": {},
        })
    }

    /// Renders the transient `forge-vm-<machine>-<attempt>.service` systemd unit file.
    pub fn render_unit(
        state_dir: &Path,
        supervisor: &str,
        machine: &Machine,
        attempt_id: &str,
    ) -> CoreResult<(String, String)> {
        Self::render_unit_for_spec(
            state_dir,
            supervisor,
            &machine.id,
            machine.spec.cpus,
            machine.spec.memory_mib,
            attempt_id,
        )
    }

    /// Renders a transient VM systemd unit file directly from resource sizing fields.
    pub fn render_unit_for_spec(
        state_dir: &Path,
        supervisor: &str,
        machine_id: &str,
        cpus: u32,
        memory_mib: u32,
        attempt_id: &str,
    ) -> CoreResult<(String, String)> {
        let dir_s = state_dir.to_string_lossy();
        if !valid_launch_path(supervisor)
            || !valid_launch_path(&dir_s)
            || !valid_hex_id(machine_id)
            || !valid_hex_id(attempt_id)
        {
            return Err(CoreError::invalid(
                "SW_LAUNCH_UNIT",
                "invalid path or identifier for systemd unit rendering",
            ));
        }
        let jail = jail_root_path(state_dir, attempt_id);
        let unit_name = vm_unit_name(machine_id, attempt_id);
        let cpu_quota = u64::from(cpus) * 100;
        let memory_max_mb = u64::from(memory_mib) + VMM_OVERHEAD_MIB;
        let unit = format!(
            "[Unit]\n\
             Description=Forge machine {machine_id}\n\
             \n\
             [Service]\n\
             Type=forking\n\
             Slice=system.slice\n\
             PIDFile={jail}/firecracker.pid\n\
             GuessMainPID=no\n\
             ExecStart={supervisor} internal vmm-launch --state-dir {dir_s} {attempt_id}\n\
             ExecStopPost={supervisor} internal vmm-exit --state-dir {dir_s} {attempt_id}\n\
             Restart=no\n\
             KillMode=control-group\n\
             TimeoutStartSec=30s\n\
             TimeoutStopSec=10s\n\
             UMask=0077\n\
             LimitNOFILE=2048\n\
             CPUAccounting=yes\n\
             MemoryAccounting=yes\n\
             CPUQuota={cpu_quota}%\n\
             MemoryMax={memory_max_mb}M\n\
             MemorySwapMax=0\n\
             OOMPolicy=stop\n\
             TasksMax=512\n\
             DevicePolicy=closed\n\
             DeviceAllow=/dev/kvm rwm\n\
             DeviceAllow=/dev/net/tun rwm\n\
             DeviceAllow=/dev/userfaultfd m\n\
             StandardInput=null\n\
             StandardOutput=null\n\
             StandardError=null\n",
            jail = jail.display(),
        );
        Ok((unit_name, unit))
    }

    fn parse_unit_with_load_state(stdout: &[u8]) -> CoreResult<(String, UnitObservation)> {
        let text = String::from_utf8_lossy(stdout);
        let mut load_state = String::new();
        let mut active_state = "";
        let mut pid = 0u32;
        let mut job = "";
        let mut invocation_id = String::new();
        let mut cgroup = String::new();
        let mut memory_current_bytes = None;
        for line in text.lines() {
            let Some((key, val)) = line.split_once('=') else {
                continue;
            };
            match key {
                "LoadState" => load_state = val.to_owned(),
                "ActiveState" => active_state = val,
                "MainPID" => {
                    pid = val.parse().map_err(|_| {
                        CoreError::invalid("SW_SYSTEMD_PARSE", "invalid MainPID from systemctl")
                    })?;
                }
                "Job" => job = val,
                "InvocationID" => invocation_id = val.to_owned(),
                "ControlGroup" => cgroup = val.to_owned(),
                "MemoryCurrent" if !val.is_empty() && val != "[not set]" => {
                    memory_current_bytes = val.parse::<u64>().ok();
                }
                _ => {}
            }
        }
        let queued = !job.is_empty() && job != "0";
        if load_state == "not-found" && pid == 0 && !queued {
            return Ok((load_state, UnitObservation::default()));
        }
        let pending = queued || active_state == "activating" || active_state == "deactivating";
        let active = queued || pending || active_state == "active";
        Ok((
            load_state,
            UnitObservation {
                active,
                pending,
                invocation_id,
                cgroup,
                pid,
                memory_current_bytes,
            },
        ))
    }

    /// Parses `systemctl show` key=value output into a [`UnitObservation`].
    pub fn parse_unit_properties(stdout: &[u8]) -> CoreResult<UnitObservation> {
        Ok(Self::parse_unit_with_load_state(stdout)?.1)
    }

    fn systemctl(&self, args: &[&str]) -> CoreResult<String> {
        let spec = CommandSpec::new("/usr/bin/systemctl")
            .args(args.iter().copied())
            .env("LC_ALL", "C")
            .timeout(SYSTEMCTL_TIMEOUT);
        let out = self.runner.run(&spec)?;
        if !out.success {
            let reason = first_stderr_reason(&out.stderr);
            let msg = if reason.is_empty() {
                format!("systemctl {} exited with {}", args.join(" "), out.code)
            } else {
                format!(
                    "systemctl {} exited with {}: {reason}",
                    args.join(" "),
                    out.code
                )
            };
            return Err(CoreError::process("SW_SYSTEMD_FAILED", msg));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Probes a systemd unit safely, treating only `LoadState=not-found` as inactive on error.
    pub fn probe_unit(&self, unit_name: &str) -> CoreResult<UnitObservation> {
        let spec = CommandSpec::new("/usr/bin/systemctl")
            .args([
                "show",
                "--no-pager",
                "--property=LoadState,ActiveState,SubState,MainPID,InvocationID,ControlGroup,MemoryCurrent,Job",
                "--",
                unit_name,
            ])
            .env("LC_ALL", "C")
            .timeout(SYSTEMCTL_TIMEOUT);
        let out = self.runner.run(&spec)?;
        let (load_state, obs) = Self::parse_unit_with_load_state(&out.stdout)?;
        if !out.success && load_state != "not-found" {
            let reason = first_stderr_reason(&out.stderr);
            let msg = if reason.is_empty() {
                format!("systemctl show {unit_name} exited with {}", out.code)
            } else {
                format!(
                    "systemctl show {unit_name} exited with {}: {reason}",
                    out.code
                )
            };
            return Err(CoreError::process("SW_SYSTEMD_FAILED", msg));
        }
        if load_state == "not-found" {
            return Ok(UnitObservation::default());
        }
        Ok(obs)
    }

    fn attempt_dir(&self, attempt_id: &str) -> PathBuf {
        self.state_dir
            .join("j")
            .join("firecracker")
            .join(attempt_id)
    }

    fn unit_name_for(&self, attempt: &LaunchAttempt) -> String {
        attempt
            .plan
            .as_ref()
            .and_then(|p| p.unit_name.clone())
            .unwrap_or_else(|| vm_unit_name(&attempt.machine_id, &attempt.id))
    }

    fn vsock_path_for(&self, attempt: &LaunchAttempt) -> PathBuf {
        attempt
            .plan
            .as_ref()
            .and_then(|p| p.vsock_socket.as_deref())
            .map(PathBuf::from)
            .unwrap_or_else(|| jail_vsock_socket_path(&self.state_dir, &attempt.id))
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn prepare_impl(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        let plan = attempt.plan.as_ref().ok_or_else(|| {
            CoreError::invalid("SW_LAUNCH_PLAN", "attempt is missing launch plan")
        })?;
        let pool = plan.pool_name.as_deref().unwrap_or(DEFAULT_STORAGE_POOL);
        if !valid_pool_name(pool) {
            return Err(CoreError::invalid(
                "SW_LAUNCH_POOL",
                "invalid storage pool name",
            ));
        }
        let expected_api = jail_api_socket_path(&self.state_dir, &attempt.id);
        if let Some(api) = plan.api_socket.as_deref()
            && Path::new(api) != expected_api
        {
            return Err(CoreError::invalid(
                "SW_LAUNCH_SOCKET",
                format!("api_socket {api} must match {}", expected_api.display()),
            ));
        }
        let expected_vsock = jail_vsock_socket_path(&self.state_dir, &attempt.id);
        if let Some(vsock) = plan.vsock_socket.as_deref()
            && Path::new(vsock) != expected_vsock
        {
            return Err(CoreError::invalid(
                "SW_LAUNCH_SOCKET",
                format!(
                    "vsock_socket {vsock} must match {}",
                    expected_vsock.display()
                ),
            ));
        }

        let jail = jail_root_path(&self.state_dir, &attempt.id);
        let attempt_dir = self.attempt_dir(&attempt.id);
        ensure_dir(&attempt_dir, 0o700)?;
        ensure_dir(&jail, 0o700)?;

        launch_stage::stage_artifacts(&self.state_dir, &jail, plan)?;
        let boot_cfg =
            launch_stage::build_or_validate_boot_config(plan, attempt, &self.zvol_dev_root, pool)?;
        write_atomic(
            &jail.join("boot.json"),
            &serde_json::to_vec(&boot_cfg)?,
            0o400,
            0o700,
        )?;

        let (unit_name, unit_body) = match (&plan.unit_name, &plan.unit) {
            (Some(name), Some(body)) if !name.is_empty() && !body.is_empty() => {
                (name.clone(), body.clone())
            }
            (name_opt, _) => {
                let supervisor = format!("{SUPERVISOR_DIRECTORY}/bin/sw-machined");
                let (derived, body) = Self::render_unit_for_spec(
                    &self.state_dir,
                    &supervisor,
                    &attempt.machine_id,
                    plan.spec.cpus,
                    plan.spec.memory_mib,
                    &attempt.id,
                )?;
                (name_opt.clone().unwrap_or(derived), body)
            }
        };

        let vmm_sha = plan
            .vmm
            .as_ref()
            .map(|v| v.manifest_sha256.clone())
            .unwrap_or_default();
        let (uid, gid) = plan
            .identity
            .as_ref()
            .map(|id| (id.uid, id.gid))
            .unwrap_or((0, 0));
        let invocation = VmmInvocation {
            resume_generation_id: attempt.resume_generation_id.clone(),
            attempt_id: attempt.id.clone(),
            machine_id: attempt.machine_id.clone(),
            host_boot_id: attempt.host_boot_id.clone(),
            vmm_sha256: vmm_sha,
            uid,
            gid,
        };
        write_atomic(
            &attempt_dir.join("launch.json"),
            &serde_json::to_vec(&invocation)?,
            0o400,
            0o700,
        )?;
        write_atomic(
            &self.unit_dir.join(&unit_name),
            unit_body.as_bytes(),
            0o600,
            0o755,
        )?;
        self.systemctl(&["daemon-reload"])?;
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn observe_impl(&self, attempt: &LaunchAttempt) -> CoreResult<LaunchProcess> {
        let unit_name = self.unit_name_for(attempt);
        let boot_id = current_host_boot_id()?;
        if !attempt.host_boot_id.is_empty() && boot_id != attempt.host_boot_id {
            return Ok(LaunchProcess {
                inactive: true,
                reason: Some("host-rebooted".to_owned()),
                ..LaunchProcess::default()
            });
        }
        let obs = self.probe_unit(&unit_name)?;
        if !obs.active {
            return Ok(LaunchProcess {
                inactive: true,
                reason: Some("unit-inactive".to_owned()),
                ..LaunchProcess::default()
            });
        }
        let mut proc_obs = LaunchProcess {
            control_ready: false,
            inactive: false,
            reason: None,
            invocation_id: (!obs.invocation_id.is_empty()).then_some(obs.invocation_id),
            pid: (obs.pid > 0).then_some(obs.pid),
            guest_boot_id: None,
            guest_version: None,
            guest_protocol: None,
            memory_current_bytes: obs.memory_current_bytes,
        };
        if !obs.pending && obs.pid > 0 {
            let sock = self.vsock_path_for(attempt);
            if let Ok(ready) = guest_vsock::probe_guest_ping(&sock, VSOCK_PROBE_TIMEOUT) {
                proc_obs.control_ready = true;
                proc_obs.guest_boot_id = Some(ready.boot_id);
                proc_obs.guest_version = Some(ready.version);
                proc_obs.guest_protocol = Some(ready.protocol);
            }
        }
        Ok(proc_obs)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn request_guest_shutdown_impl(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        let unit_name = self.unit_name_for(attempt);
        let obs = self.probe_unit(&unit_name)?;
        if !obs.active {
            return Ok(());
        }
        let sock = self.vsock_path_for(attempt);
        if guest_vsock::request_guest_poweroff(
            &sock,
            attempt.process.guest_boot_id.as_deref(),
            VSOCK_SHUTDOWN_TIMEOUT,
        )
        .is_ok()
        {
            return Ok(());
        }
        self.systemctl(&["stop", "--", &unit_name])?;
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn cleanup_impl(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        let unit_path = self.unit_dir.join(self.unit_name_for(attempt));
        if unit_path.exists() {
            let _ = fs::remove_file(&unit_path);
        }
        let dir = self.attempt_dir(&attempt.id);
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|err| {
                CoreError::fs(
                    "SW_LAUNCH_CLEANUP",
                    format!("remove {}: {err}", dir.display()),
                )
            })?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl LaunchDriver for FirecrackerLaunchDriver {
    fn prepare_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        self.prepare_impl(attempt)
    }
    fn start_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        self.systemctl(&["start", "--", &self.unit_name_for(attempt)])?;
        Ok(())
    }
    fn request_guest_shutdown(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        self.request_guest_shutdown_impl(attempt)
    }
    fn stop_attempt(&self, attempt: &LaunchAttempt, force: bool) -> CoreResult<()> {
        if force {
            self.systemctl(&["stop", "--", &self.unit_name_for(attempt)])?;
            Ok(())
        } else {
            self.request_guest_shutdown_impl(attempt)
        }
    }
    fn observe_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<LaunchProcess> {
        self.observe_impl(attempt)
    }
    fn read_boot_log(&self, attempt: &LaunchAttempt) -> CoreResult<BootLogRecord> {
        launch_stage::read_boot_log(&self.attempt_dir(&attempt.id), attempt)
    }
    fn read_exit_status(&self, attempt: &LaunchAttempt) -> CoreResult<ExitStatusRecord> {
        launch_stage::read_exit_status(&self.attempt_dir(&attempt.id), attempt)
    }
    fn cleanup_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        self.cleanup_impl(attempt)
    }
}

#[cfg(not(target_os = "linux"))]
impl LaunchDriver for FirecrackerLaunchDriver {
    fn prepare_attempt(&self, _: &LaunchAttempt) -> CoreResult<()> {
        unsupported_linux()
    }
    fn start_attempt(&self, _: &LaunchAttempt) -> CoreResult<()> {
        unsupported_linux()
    }
    fn request_guest_shutdown(&self, _: &LaunchAttempt) -> CoreResult<()> {
        unsupported_linux()
    }
    fn stop_attempt(&self, _: &LaunchAttempt, _: bool) -> CoreResult<()> {
        unsupported_linux()
    }
    fn observe_attempt(&self, _: &LaunchAttempt) -> CoreResult<LaunchProcess> {
        unsupported_linux()
    }
    fn read_boot_log(&self, _: &LaunchAttempt) -> CoreResult<BootLogRecord> {
        unsupported_linux()
    }
    fn read_exit_status(&self, _: &LaunchAttempt) -> CoreResult<ExitStatusRecord> {
        unsupported_linux()
    }
    fn cleanup_attempt(&self, _: &LaunchAttempt) -> CoreResult<()> {
        unsupported_linux()
    }
}
