//! Process dump protection, as `temporaryaccess.ProtectProcess` applies it:
//! no core files and no dumpable state. Commands inherit the zero core limit.

use crate::sys::check;
use std::io;

pub(crate) fn protect() -> io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit reads one live rlimit.
    check(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) })?;
    // SAFETY: PR_SET_DUMPABLE takes only integer arguments.
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })?;
    if protected() {
        Ok(())
    } else {
        Err(io::Error::other(
            "temporary access requires process dumps to be disabled",
        ))
    }
}

/// Whether the kernel state matches the advertised capability.
pub(crate) fn protected() -> bool {
    let mut limit = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: PR_GET_DUMPABLE takes only integer arguments.
    let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
    // SAFETY: getrlimit writes one live rlimit.
    let limited = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } == 0;
    dumpable == 0 && limited && limit.rlim_cur == 0 && limit.rlim_max == 0
}
