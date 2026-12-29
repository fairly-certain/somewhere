//! Platform awake clock reading across process boundaries (excludes system sleep).

use std::time::Duration;

/// Returns how long the host has been awake as a [`Duration`]:
/// `CLOCK_MONOTONIC` on Linux (excludes suspend) and `CLOCK_UPTIME_RAW` on macOS (excludes sleep).
#[cfg(target_os = "linux")]
pub fn awake() -> Duration {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u32::try_from(ts.tv_nsec).unwrap_or(0);
    Duration::new(secs, nanos)
}

/// Returns how long the macOS host has been awake via `CLOCK_UPTIME_RAW` (excludes sleep).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn awake() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, properly aligned mutable `libc::timespec` passed to
    // `clock_gettime` with macOS's built-in `CLOCK_UPTIME_RAW` clock identifier.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_UPTIME_RAW, &mut ts) };
    if rc != 0 {
        return Duration::ZERO;
    }
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u32::try_from(ts.tv_nsec).unwrap_or(0);
    Duration::new(secs, nanos)
}

/// Fallback awake clock on other platforms.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn awake() -> Duration {
    sw_tools_core::time::monotonic_elapsed()
}
