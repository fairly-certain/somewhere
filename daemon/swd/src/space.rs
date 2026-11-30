//! The free space on the store's volume, which the kernel's disk headroom reads
//! (`sw_kernel::Headroom`): `statvfs` through the C library, the space an unprivileged
//! process may still write.
#![expect(unsafe_code, reason = "statvfs through the C library")]

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use sw_kernel::{Gauge, Volume};

/// The host's file systems, read with `statvfs`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Statvfs;

/// A count `statvfs` answers in its platform's width, as bytes.
fn wide(n: impl Into<u64>) -> u64 {
    n.into()
}

impl Volume for Statvfs {
    fn free(&self, path: &Path) -> io::Result<u64> {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
        // SAFETY: the path is a NUL-terminated string that outlives the call, and stat is
        // writable memory the size of one statvfs, which the call fills.
        if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: statvfs answered 0, so it wrote the whole struct, which was zeroed before.
        let stat = unsafe { stat.assume_init() };
        Ok(wide(stat.f_bavail).saturating_mul(wide(stat.f_frsize)))
    }
}

/// The gauge `forged` keeps on its store: the host's file systems against the store's
/// floor, `Gauge::FLOOR`.
pub fn gauge() -> Gauge {
    Gauge {
        floor: Gauge::FLOOR,
        volume: Arc::new(Statvfs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statvfs_reads_the_free_space_of_a_directory_and_refuses_one_that_is_missing() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let free = Statvfs.free(dir.path()).expect("the volume reads");
        assert!(free > 0, "{free}");
        assert!(Statvfs.free(&dir.path().join("missing")).is_err());
    }
}
