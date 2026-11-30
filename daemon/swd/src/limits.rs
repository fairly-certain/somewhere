//! The open file limit. A shell or the init system starts the daemon at a soft limit that a
//! busy socket can reach: 256 on macOS, where launchd and a login shell both default to it.
//! Every connection, stream and store handle is a descriptor, so at that limit the daemon's
//! accept fails and clients that had nothing to do with the load are dropped. Go raises its
//! own soft limit to the hard limit at start, so the Go daemon never met it; `forged` does
//! the same before it serves. On macOS the kernel caps a process at `kern.maxfilesperproc`,
//! below an unlimited hard limit.
#![expect(
    unsafe_code,
    reason = "getrlimit and setrlimit, and on macOS sysctlbyname, through the C library"
)]

use std::io;

/// Raises the soft limit on open files to the most this process may have, and answers the
/// limit before and after.
pub fn raise_open_files() -> io::Result<(u64, u64)> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one rlimit through a pointer to a live local.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let before = limit.rlim_cur;
    let most = ceiling(limit.rlim_max)?;
    if most <= before {
        return Ok((before, before));
    }
    limit.rlim_cur = most;
    // SAFETY: setrlimit reads one rlimit through a pointer to a live local.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((before, most))
}

/// The hard limit, which Linux enforces as it is.
#[cfg(not(target_os = "macos"))]
fn ceiling(hard: u64) -> io::Result<u64> {
    Ok(hard)
}

/// The hard limit capped by `kern.maxfilesperproc`: macOS refuses a soft limit above it.
#[cfg(target_os = "macos")]
fn ceiling(hard: u64) -> io::Result<u64> {
    let mut value: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is a NUL-terminated string; value and size describe one c_int the call
    // may write, and no new value is set.
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut value).cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(hard.min(u64::try_from(value).unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_soft_limit_rises_to_the_most_the_process_may_have() {
        let (before, after) = raise_open_files().expect("the limit");
        assert!(after >= before);
        let (again, same) = raise_open_files().expect("the limit again");
        assert_eq!(
            (again, same),
            (after, after),
            "a second raise changes nothing"
        );
    }
}
