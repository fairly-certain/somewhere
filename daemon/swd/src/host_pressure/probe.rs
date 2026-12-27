//! OS-specific non-blocking host CPU and memory metric probes for [`crate::host_pressure`].
#![cfg_attr(
    target_os = "macos",
    expect(
        unsafe_code,
        reason = "getloadavg, sysctlbyname, and host_statistics64 through libc"
    )
)]

#[cfg(any(target_os = "linux", test))]
use std::path::{Component, Path, PathBuf};
#[cfg(any(target_os = "linux", test))]
use std::sync::{Mutex, PoisonError};

use super::RawHostSample;

#[cfg(any(target_os = "linux", test))]
pub(super) const CGROUP_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

#[cfg(target_os = "linux")]
static SELF_CGROUP_V2_REL: Mutex<Option<(std::time::Duration, PathBuf)>> = Mutex::new(None);

#[cfg(target_os = "linux")]
static CGROUP_CLOCK_ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

#[cfg(any(target_os = "linux", test))]
pub(super) fn cached_cgroup_v2_rel(
    cache: &Mutex<Option<(std::time::Duration, PathBuf)>>,
    cgroup_file: &Path,
    now_elapsed: std::time::Duration,
) -> Option<PathBuf> {
    {
        let guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((cached_at, ref rel)) = *guard
            && now_elapsed.saturating_sub(cached_at) < CGROUP_CACHE_TTL
        {
            return Some(rel.clone());
        }
    }
    // Never cache `None` permanently so transient read failures retry on the next sample.
    let fresh = read_cgroup_v2_rel(cgroup_file);
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    *guard = fresh.as_ref().map(|rel| (now_elapsed, rel.clone()));
    fresh
}

#[cfg(target_os = "linux")]
pub(super) fn probe_os() -> RawHostSample {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    #[expect(
        clippy::disallowed_methods,
        reason = "bounded monotonic TTL for refreshing /proc/self/cgroup path"
    )]
    let origin = *CGROUP_CLOCK_ORIGIN.get_or_init(std::time::Instant::now);
    let now_elapsed = origin.elapsed();
    let cgroup_rel = cached_cgroup_v2_rel(
        &SELF_CGROUP_V2_REL,
        Path::new("/proc/self/cgroup"),
        now_elapsed,
    );
    probe_linux_with_cgroup(
        Path::new("/proc"),
        Path::new("/sys/fs/cgroup"),
        cpus,
        cgroup_rel.as_deref(),
    )
}

#[cfg(test)]
pub(super) fn probe_linux_at(
    proc_root: &Path,
    cgroup_root: &Path,
    host_cpus: f64,
) -> RawHostSample {
    let cgroup_rel = read_cgroup_v2_rel(&proc_root.join("self/cgroup"));
    probe_linux_with_cgroup(proc_root, cgroup_root, host_cpus, cgroup_rel.as_deref())
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn probe_linux_with_cgroup(
    proc_root: &Path,
    cgroup_root: &Path,
    host_cpus: f64,
    cgroup_rel: Option<&Path>,
) -> RawHostSample {
    let mut effective_cpus = host_cpus.max(1.0);
    let (mut mem_total_mib, mut mem_available_mib) = read_proc_meminfo(&proc_root.join("meminfo"));
    let load1 = read_proc_load1(&proc_root.join("loadavg"));

    if let Some(rel) = cgroup_rel {
        let mut cursor = rel;
        loop {
            let dir = if cursor.as_os_str() == "." {
                cgroup_root.to_path_buf()
            } else {
                cgroup_root.join(cursor)
            };
            if let Some(quota_cpus) = read_cgroup_cpu_max(&dir.join("cpu.max")) {
                effective_cpus = effective_cpus.min(quota_cpus);
            }
            if let Some((limit_mib, avail_mib)) = read_cgroup_memory(&dir) {
                if mem_total_mib == 0 {
                    mem_total_mib = limit_mib;
                } else {
                    mem_total_mib = mem_total_mib.min(limit_mib);
                }
                mem_available_mib = mem_available_mib.min(avail_mib);
            }
            if cursor.as_os_str() == "." {
                break;
            }
            cursor = match cursor.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
        }
    }

    let cpu_load_ratio = (load1 / effective_cpus.max(0.01)).max(0.0);
    RawHostSample {
        cpu_load_ratio,
        mem_available_mib,
        mem_total_mib,
    }
}

#[cfg(any(target_os = "linux", test))]
fn read_proc_meminfo(path: &Path) -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return (0, 0);
    };
    let mut total_kib: u64 = 0;
    let mut avail_kib: u64 = 0;
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(num) = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total_kib = num,
            "MemAvailable" => avail_kib = num,
            _ => {}
        }
    }
    (total_kib / 1024, avail_kib / 1024)
}

#[cfg(any(target_os = "linux", test))]
fn read_proc_load1(path: &Path) -> f64 {
    let Ok(text) = std::fs::read_to_string(path) else {
        return 0.0;
    };
    text.split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0)
}

#[cfg(any(target_os = "linux", test))]
fn read_cgroup_v2_rel(path: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        if let Some(raw) = line.strip_prefix("0::/") {
            let cleaned: PathBuf = Path::new(raw.trim())
                .components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .collect();
            return Some(if cleaned.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                cleaned
            });
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn read_cgroup_cpu_max(path: &Path) -> Option<f64> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut parts = text.split_whitespace();
    let quota = parts.next()?;
    let period = parts.next()?.parse::<u64>().ok()?;
    if quota == "max" || period == 0 {
        return None;
    }
    let limit = quota.parse::<u64>().ok()?;
    (limit > 0).then_some(limit as f64 / period as f64)
}

#[cfg(any(target_os = "linux", test))]
fn read_cgroup_memory(dir: &Path) -> Option<(u64, u64)> {
    let max_raw = std::fs::read_to_string(dir.join("memory.max")).ok()?;
    let trimmed = max_raw.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    let max_bytes = trimmed.parse::<u64>().ok()?;
    let cur_raw = std::fs::read_to_string(dir.join("memory.current")).ok()?;
    let cur_bytes = cur_raw.trim().parse::<u64>().ok()?;
    let avail_bytes = max_bytes.saturating_sub(cur_bytes);
    Some((max_bytes / (1024 * 1024), avail_bytes / (1024 * 1024)))
}

#[cfg(target_os = "macos")]
pub(super) fn probe_os() -> RawHostSample {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    let mut load = [0.0_f64; 1];
    // SAFETY: `load` has room for 1 `c_double` and `nelem` is 1.
    let load1 = if unsafe { libc::getloadavg(load.as_mut_ptr(), 1) } == 1 {
        load[0].max(0.0)
    } else {
        0.0
    };

    let mut mem_bytes: u64 = 0;
    let mut mem_len = std::mem::size_of::<u64>();
    let name = c"hw.memsize";
    // SAFETY: `name` is a NUL-terminated static C string, `mem_bytes` is valid writable u64
    // storage, and `mem_len` holds its byte size.
    let rc_mem = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut mem_bytes).cast(),
            &raw mut mem_len,
            std::ptr::null_mut(),
            0,
        )
    };
    let mem_total_mib = if rc_mem == 0 {
        mem_bytes / (1024 * 1024)
    } else {
        0
    };

    // SAFETY: `_SC_PAGESIZE` is a valid sysconf name returning > 0 on macOS.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_bytes = u64::try_from(page_size).unwrap_or(4096);
    let mut vm = std::mem::MaybeUninit::<libc::vm_statistics64_data_t>::zeroed();
    let mut count = libc::HOST_VM_INFO64_COUNT;
    #[allow(deprecated)]
    // SAFETY: `mach_host_self()` returns the host port and `vm` has `HOST_VM_INFO64_COUNT`
    // integer words of writable storage.
    let rc_vm = unsafe {
        libc::host_statistics64(
            libc::mach_host_self(),
            libc::HOST_VM_INFO64,
            vm.as_mut_ptr().cast(),
            &raw mut count,
        )
    };
    let mem_available_mib = if rc_vm == libc::KERN_SUCCESS {
        // SAFETY: `host_statistics64` returned `KERN_SUCCESS` so `vm` is initialized.
        let vm = unsafe { vm.assume_init() };
        let free_pages = u64::from(vm.free_count)
            .saturating_add(u64::from(vm.inactive_count))
            .saturating_add(u64::from(vm.purgeable_count));
        free_pages.saturating_mul(page_bytes) / (1024 * 1024)
    } else {
        0
    };

    RawHostSample {
        cpu_load_ratio: (load1 / cpus.max(1.0)).max(0.0),
        mem_available_mib,
        mem_total_mib,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn probe_os() -> RawHostSample {
    RawHostSample {
        cpu_load_ratio: 0.0,
        mem_available_mib: 0,
        mem_total_mib: 0,
    }
}
