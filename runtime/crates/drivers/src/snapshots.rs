//! Native Linux Firecracker snapshot, resume, and memory capture cleanup driver.

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use sw_compute::{Clock as _, SystemClock};
use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::fs::{ensure_dir, sha256_hex, write_atomic};
use sw_machined_core::wire::LaunchAttempt;

#[cfg(not(target_os = "linux"))]
use crate::traits::unsupported_linux;
use crate::traits::{
    SnapshotArtifacts, SnapshotCompatibility, SnapshotDriver, SnapshotFile, jail_root_path,
    valid_hex_id,
};

const MAX_API_RESPONSE_BYTES: usize = 1 << 20;

/// Native Firecracker snapshot driver communicating over the jailed API Unix socket.
#[derive(Debug, Clone)]
pub struct FirecrackerSnapshotDriver {
    state_dir: PathBuf,
}

impl FirecrackerSnapshotDriver {
    /// Creates a new snapshot driver rooted at `state_dir`.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
        }
    }

    fn api_socket(&self, attempt: &LaunchAttempt) -> PathBuf {
        attempt
            .plan
            .as_ref()
            .and_then(|p| p.api_socket.as_deref())
            .map(PathBuf::from)
            .unwrap_or_else(|| jail_root_path(&self.state_dir, &attempt.id).join("a.sock"))
    }

    fn memory_capture_dir(&self, capture_id: &str) -> PathBuf {
        self.state_dir.join("memory").join(capture_id)
    }

    /// Sends one bounded HTTP/1.1 request over the Firecracker Unix API socket.
    pub fn api_request(
        socket_path: &Path,
        method: &str,
        path: &str,
        payload: Option<&Value>,
    ) -> CoreResult<(u16, Vec<u8>)> {
        let mut stream = UnixStream::connect(socket_path).map_err(|err| {
            CoreError::io(
                format!("connect Firecracker API {}", socket_path.display()),
                err,
            )
        })?;
        let timeout = Duration::from_secs(30);
        stream
            .set_read_timeout(Some(timeout))
            .and_then(|()| stream.set_write_timeout(Some(timeout)))
            .map_err(|err| CoreError::io("set Firecracker API timeout", err))?;

        let body = match payload {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: vmm\r\nConnection: close\r\n");
        if !body.is_empty() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        req.push_str("\r\n");
        let mut wire = req.into_bytes();
        wire.extend_from_slice(&body);
        stream
            .write_all(&wire)
            .and_then(|()| stream.flush())
            .map_err(|err| CoreError::io("write Firecracker API request", err))?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut expected_total: Option<usize> = None;
        loop {
            let n = stream
                .read(&mut chunk)
                .map_err(|err| CoreError::io("read Firecracker API response", err))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > MAX_API_RESPONSE_BYTES {
                return Err(CoreError::MessageLimit(
                    "Firecracker API response exceeded 1 MiB limit".to_owned(),
                ));
            }
            if expected_total.is_none()
                && let Some(sep) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let head = String::from_utf8_lossy(&buf[..sep]);
                if let Some(len) = parse_content_length(&head) {
                    expected_total = Some(sep + 4 + len);
                }
            }
            if let Some(total) = expected_total
                && buf.len() >= total
            {
                buf.truncate(total);
                break;
            }
        }
        parse_http_response(&buf)
    }

    fn require_status(
        socket: &Path,
        method: &str,
        path: &str,
        payload: Option<&Value>,
        want: u16,
    ) -> CoreResult<Vec<u8>> {
        let (status, body) = Self::api_request(socket, method, path, payload)?;
        if status != want {
            let detail = String::from_utf8_lossy(&body);
            return Err(CoreError::invalid(
                "SW_SNAPSHOT_API",
                format!(
                    "Firecracker {method} {path} returned HTTP {status}: {}",
                    detail.trim()
                ),
            ));
        }
        Ok(body)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn create_snapshot_impl(
        &self,
        attempt: &LaunchAttempt,
        capture_id: &str,
        suspension_id: &str,
    ) -> CoreResult<SnapshotArtifacts> {
        if !valid_hex_id(capture_id) || !valid_hex_id(suspension_id) {
            return Err(CoreError::invalid(
                "SW_SNAPSHOT_ID",
                "invalid capture or suspension identifier",
            ));
        }
        let socket = self.api_socket(attempt);
        let capture_dir = self.memory_capture_dir(capture_id);
        ensure_dir(&capture_dir, 0o700)?;

        let jail = jail_root_path(&self.state_dir, &attempt.id);
        let mem_name = format!("save-{capture_id}-memory");
        let state_name = format!("save-{capture_id}-state");

        Self::require_status(
            &socket,
            "PATCH",
            "/vm",
            Some(&json!({"state": "Paused"})),
            204,
        )?;
        Self::require_status(
            &socket,
            "PUT",
            "/snapshot/create",
            Some(&json!({
                "snapshot_type": "Full",
                "snapshot_path": format!("/{state_name}"),
                "mem_file_path": format!("/{mem_name}"),
                "sync_snapshot_files": true,
            })),
            204,
        )?;

        let mem_src = jail.join(&mem_name);
        let state_src = jail.join(&state_name);
        let mem_dst = capture_dir.join("memory");
        let state_dst = capture_dir.join("state");
        sw_machined_core::fs::rename_atomic(&mem_src, &mem_dst)?;
        sw_machined_core::fs::rename_atomic(&state_src, &state_dst)?;

        let memory = file_digest(&mem_dst)?;
        let state = file_digest(&state_dst)?;
        let compat = host_compatibility(attempt)?;
        let artifacts = SnapshotArtifacts {
            id: capture_id.to_owned(),
            suspension_id: suspension_id.to_owned(),
            machine_id: attempt.machine_id.clone(),
            source_attempt_id: attempt.id.clone(),
            host_boot_id: attempt.host_boot_id.clone(),
            compatibility: compat,
            memory,
            state,
            captured_at: SystemClock.now().to_string(),
        };
        let receipt = serde_json::to_vec(&artifacts)?;
        write_atomic(&capture_dir.join("receipt.json"), &receipt, 0o400, 0o700)?;
        Ok(artifacts)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn load_snapshot_impl(
        &self,
        attempt: &LaunchAttempt,
        _generation_id: &str,
        memory_path: &Path,
        state_path: &Path,
    ) -> CoreResult<()> {
        let socket = self.api_socket(attempt);
        let jail = jail_root_path(&self.state_dir, &attempt.id);
        let saved = jail.join("saved");
        ensure_dir(&saved, 0o550)?;
        let mem_dst = saved.join("memory");
        let state_dst = saved.join("state");
        if memory_path != mem_dst {
            fs::hard_link(memory_path, &mem_dst).map_err(|err| {
                CoreError::fs("SW_SNAPSHOT_LINK", format!("link memory into jail: {err}"))
            })?;
        }
        if state_path != state_dst {
            fs::hard_link(state_path, &state_dst).map_err(|err| {
                CoreError::fs("SW_SNAPSHOT_LINK", format!("link state into jail: {err}"))
            })?;
        }
        Self::require_status(
            &socket,
            "PUT",
            "/snapshot/load",
            Some(&json!({
                "snapshot_path": "/saved/state",
                "mem_backend": {
                    "backend_type": "File",
                    "backend_path": "/saved/memory",
                },
                "enable_diff_snapshots": false,
                "resume_vm": false,
            })),
            204,
        )?;
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn remove_capture_impl(&self, capture_id: &str, attempt_id: Option<&str>) -> CoreResult<()> {
        if !valid_hex_id(capture_id) {
            return Err(CoreError::invalid(
                "SW_SNAPSHOT_ID",
                "invalid capture identifier",
            ));
        }
        for dir in [
            self.memory_capture_dir(capture_id),
            self.state_dir.join("memory-captures").join(capture_id),
        ] {
            if dir.exists() {
                fs::remove_dir_all(&dir).map_err(|err| {
                    CoreError::fs(
                        "SW_MEMORY_CLEANUP",
                        format!("remove {}: {err}", dir.display()),
                    )
                })?;
            }
        }
        if let Some(aid) = attempt_id
            && valid_hex_id(aid)
        {
            let jail = jail_root_path(&self.state_dir, aid);
            for suffix in ["memory", "state"] {
                let scratch = jail.join(format!("save-{capture_id}-{suffix}"));
                if scratch.exists() {
                    let _ = fs::remove_file(&scratch);
                }
            }
        }
        Ok(())
    }
}

fn parse_content_length(head: &str) -> Option<usize> {
    head.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<usize>().ok())
            .flatten()
    })
}

fn parse_http_response(raw: &[u8]) -> CoreResult<(u16, Vec<u8>)> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            CoreError::Protocol("malformed HTTP response from Firecracker".to_owned())
        })?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    let status_line = head.lines().next().ok_or_else(|| {
        CoreError::Protocol("missing HTTP status line from Firecracker".to_owned())
    })?;
    let code_str = status_line.split_whitespace().nth(1).ok_or_else(|| {
        CoreError::Protocol("missing HTTP status code from Firecracker".to_owned())
    })?;
    let status: u16 = code_str
        .parse()
        .map_err(|_| CoreError::Protocol(format!("invalid HTTP status code: {code_str}")))?;
    Ok((status, raw[sep + 4..].to_vec()))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn file_digest(path: &Path) -> CoreResult<SnapshotFile> {
    let mut file = fs::File::open(path)
        .map_err(|err| CoreError::io(format!("open {}", path.display()), err))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|err| CoreError::io(format!("read {}", path.display()), err))?;
    Ok(SnapshotFile {
        path: path.to_string_lossy().into_owned(),
        bytes: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn host_compatibility(attempt: &LaunchAttempt) -> CoreResult<SnapshotCompatibility> {
    let host_kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let mut lines: Vec<String> = cpuinfo
        .lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            match k {
                "vendor_id" | "cpu family" | "model" | "model name" | "stepping" | "microcode"
                | "flags" | "Features" | "CPU implementer" | "CPU architecture" | "CPU variant"
                | "CPU part" | "CPU revision" => Some(format!("{k}:{}", v.trim())),
                _ => None,
            }
        })
        .collect();
    lines.sort();
    lines.dedup();
    let plan = attempt.plan.as_ref();
    Ok(SnapshotCompatibility {
        architecture: std::env::consts::ARCH.to_owned(),
        host_kernel,
        cpu_sha256: sha256_hex(lines.join("\n").as_bytes()),
        vmm_sha256: plan
            .and_then(|p| p.vmm.as_ref())
            .map(|v| v.manifest_sha256.clone())
            .unwrap_or_default(),
        kernel_sha256: plan
            .and_then(|p| p.kernel.as_ref())
            .map(|k| k.manifest_sha256.clone())
            .unwrap_or_default(),
        memory_bytes: plan
            .map(|p| u64::from(p.spec.memory_mib) << 20)
            .unwrap_or(0),
    })
}

#[cfg(target_os = "linux")]
impl SnapshotDriver for FirecrackerSnapshotDriver {
    fn pause_vm(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        let socket = self.api_socket(attempt);
        Self::require_status(
            &socket,
            "PATCH",
            "/vm",
            Some(&json!({"state": "Paused"})),
            204,
        )?;
        Ok(())
    }

    fn create_snapshot(
        &self,
        attempt: &LaunchAttempt,
        capture_id: &str,
        suspension_id: &str,
    ) -> CoreResult<SnapshotArtifacts> {
        self.create_snapshot_impl(attempt, capture_id, suspension_id)
    }

    fn load_snapshot(
        &self,
        attempt: &LaunchAttempt,
        generation_id: &str,
        memory_path: &Path,
        state_path: &Path,
    ) -> CoreResult<()> {
        self.load_snapshot_impl(attempt, generation_id, memory_path, state_path)
    }

    fn resume_vm(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        let socket = self.api_socket(attempt);
        Self::require_status(
            &socket,
            "PATCH",
            "/vm",
            Some(&json!({"state": "Resumed"})),
            204,
        )?;
        Ok(())
    }

    fn sync_guest_clock(&self, _attempt: &LaunchAttempt) -> CoreResult<()> {
        // Guest clock sync runs over guest-control vsock channel when guest agent connects.
        Ok(())
    }

    fn remove_memory_capture(&self, capture_id: &str, attempt_id: Option<&str>) -> CoreResult<()> {
        self.remove_capture_impl(capture_id, attempt_id)
    }
}

#[cfg(not(target_os = "linux"))]
impl SnapshotDriver for FirecrackerSnapshotDriver {
    fn pause_vm(&self, _: &LaunchAttempt) -> CoreResult<()> {
        unsupported_linux()
    }
    fn create_snapshot(
        &self,
        _: &LaunchAttempt,
        _: &str,
        _: &str,
    ) -> CoreResult<SnapshotArtifacts> {
        unsupported_linux()
    }
    fn load_snapshot(&self, _: &LaunchAttempt, _: &str, _: &Path, _: &Path) -> CoreResult<()> {
        unsupported_linux()
    }
    fn resume_vm(&self, _: &LaunchAttempt) -> CoreResult<()> {
        unsupported_linux()
    }
    fn sync_guest_clock(&self, _: &LaunchAttempt) -> CoreResult<()> {
        unsupported_linux()
    }
    fn remove_memory_capture(&self, _: &str, _: Option<&str>) -> CoreResult<()> {
        unsupported_linux()
    }
}
