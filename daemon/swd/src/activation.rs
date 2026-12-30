//! Socket activation (rust-r2.md, "forged"): on Linux the socket systemd passes through
//! `LISTEN_FDS`, on macOS the socket launchd passes through `launch_activate_socket`. The
//! init system owns the socket, so a client never races a daemon start. This is one of the
//! modules of `forged` that allow `unsafe`, each block with its `// SAFETY:` comment.
#![expect(
    unsafe_code,
    reason = "taking an inherited descriptor and calling launchd's C interface need unsafe"
)]

use std::os::unix::net::UnixListener;

use crate::SwdError;

/// The init system this build takes its socket from, which `forged --version` reports so
/// `sw daemon install` can refuse a build it cannot activate.
#[cfg(target_os = "linux")]
pub const ACTIVATION: &str = "systemd";
#[cfg(target_os = "macos")]
pub const ACTIVATION: &str = "launchd";
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub const ACTIVATION: &str = "none";

/// The socket the init system passed, or none when it passed none.
pub fn activated() -> Result<Option<UnixListener>, SwdError> {
    platform::activated()
}

/// Reads systemd's variables: the listener at `fd` when `listen_pid` names `pid` and
/// `listen_fds` counts exactly one descriptor, as sd_listen_fds(3) describes.
pub fn inherited(
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    pid: u32,
) -> Result<bool, SwdError> {
    match (listen_pid, listen_fds) {
        (None, None) => Ok(false),
        (Some(p), _) if p != pid.to_string() => Ok(false),
        (_, fds) => match fds.and_then(|f| f.parse::<u32>().ok()) {
            Some(1) => Ok(true),
            Some(n) => Err(SwdError::Activation(format!(
                "the init system passed {n} sockets; swd.socket passes one"
            ))),
            None => Err(SwdError::Activation(format!(
                "LISTEN_FDS is {fds:?}, not a count of sockets"
            ))),
        },
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixListener;

    use crate::SwdError;

    /// The first descriptor systemd passes, SD_LISTEN_FDS_START.
    const LISTEN_FDS_START: i32 = 3;

    pub(super) fn activated() -> Result<Option<UnixListener>, SwdError> {
        let pid = std::env::var("LISTEN_PID").ok();
        let fds = std::env::var("LISTEN_FDS").ok();
        for name in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
            // SAFETY: forged reads activation before it starts the runtime or any thread,
            // so nothing reads the environment concurrently; the variables are removed so
            // the processes forged runs do not inherit them.
            unsafe { std::env::remove_var(name) };
        }
        if !super::inherited(pid.as_deref(), fds.as_deref(), std::process::id())? {
            return Ok(None);
        }
        // SAFETY: LISTEN_PID names this process and LISTEN_FDS counts one descriptor, so
        // systemd passed descriptor 3 to this process alone, open and listening, and
        // nothing else in the process owns it.
        let listener = unsafe { UnixListener::from_raw_fd(LISTEN_FDS_START) };
        listener
            .set_nonblocking(true)
            .map_err(|e| SwdError::Activation(format!("the activated socket: {e}")))?;
        Ok(Some(listener))
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixListener;

    use crate::SwdError;

    unsafe extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut libc::c_int,
            count: *mut libc::size_t,
        ) -> libc::c_int;
    }

    /// The socket name the agent's plist declares.
    const SOCKET: &str = "Listeners";

    pub(super) fn activated() -> Result<Option<UnixListener>, SwdError> {
        let name = CString::new(SOCKET).map_err(|e| SwdError::Activation(e.to_string()))?;
        let mut fds: *mut libc::c_int = std::ptr::null_mut();
        let mut count: libc::size_t = 0;
        // SAFETY: name is a valid C string for the call's duration, and fds and count are
        // valid out-pointers; launchd fills them or returns an error code.
        let status = unsafe { launch_activate_socket(name.as_ptr(), &mut fds, &mut count) };
        if status == libc::ESRCH || status == libc::ENOENT {
            return Ok(None);
        }
        if status != 0 {
            return Err(SwdError::Activation(format!(
                "launch_activate_socket answered {status}"
            )));
        }
        let first = if count == 1 && !fds.is_null() {
            // SAFETY: launchd returned one descriptor in an array it allocated, so the
            // first element is readable.
            Some(unsafe { *fds })
        } else {
            None
        };
        // SAFETY: launchd allocated the array with malloc and the caller frees it.
        unsafe { libc::free(fds.cast()) };
        let fd = first.ok_or_else(|| {
            SwdError::Activation(format!(
                "launchd passed {count} sockets; the agent declares one"
            ))
        })?;
        // SAFETY: launchd passed this descriptor to this process alone, open and listening.
        let listener = unsafe { UnixListener::from_raw_fd(fd) };
        listener
            .set_nonblocking(true)
            .map_err(|e| SwdError::Activation(format!("the activated socket: {e}")))?;
        Ok(Some(listener))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod platform {
    use std::os::unix::net::UnixListener;

    use crate::SwdError;

    pub(super) fn activated() -> Result<Option<UnixListener>, SwdError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_variables_naming_this_process_are_its_activation() {
        assert!(!inherited(None, None, 42).unwrap());
        assert!(
            !inherited(Some("41"), Some("1"), 42).unwrap(),
            "meant for another process"
        );
        assert!(!inherited(Some("not-a-pid"), Some("1"), 42).unwrap());
        assert!(inherited(Some("42"), Some("1"), 42).unwrap());
        assert!(inherited(Some("42"), Some("0"), 42).is_err());
        assert!(inherited(Some("42"), Some("2"), 42).is_err());
        assert!(inherited(Some("42"), Some("x"), 42).is_err());
    }
}
