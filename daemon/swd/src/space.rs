//! The free space on the store's volume, which the kernel's disk headroom reads
//! (`sw_kernel::Headroom`): `statvfs` through the C library, the space an unprivileged
//! process may still write.
#![expect(unsafe_code, reason = "statvfs through the C library")]

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use sw_kernel::{Gauge, Volume};

/// How long a `statvfs` headroom measurement is reused before calling the kernel again.
const CACHE_TTL: Duration = Duration::from_millis(250);

/// The host's file systems, read with `statvfs`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Statvfs;

/// A `Volume` that caches the last `statvfs` measurement per path for [`CACHE_TTL`], so
/// repeated kernel steps never issue a syscall on every tick.
#[derive(Debug, Default)]
struct CachedStatvfs {
    inner: Statvfs,
    cache: Mutex<Option<(PathBuf, Instant, u64)>>,
}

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

impl Volume for CachedStatvfs {
    fn free(&self, path: &Path) -> io::Result<u64> {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): monotonic 250ms TTL cache for statvfs headroom"
        )]
        let now = Instant::now();
        {
            let guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((cached_path, at, free)) = guard.as_ref()
                && cached_path.as_path() == path
                && now.duration_since(*at) < CACHE_TTL
            {
                return Ok(*free);
            }
        }
        let free = self.inner.free(path)?;
        let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Some((path.to_path_buf(), now, free));
        Ok(free)
    }
}

/// The gauge `forged` keeps on its store for admission checks: always reads fresh `statvfs`
/// against the store's floor, `Gauge::FLOOR`, so admission never admits work on a stale reading.
pub fn gauge() -> Gauge {
    Gauge {
        floor: Gauge::FLOOR,
        volume: Arc::new(Statvfs),
    }
}

/// A TTL-cached gauge for observational readiness/status reads only; never pass this to
/// kernel admission checks.
pub fn cached_gauge() -> Gauge {
    Gauge {
        floor: Gauge::FLOOR,
        volume: Arc::new(CachedStatvfs::default()),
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

    #[test]
    fn cached_statvfs_reuses_measurement_within_ttl_and_does_not_cache_errors() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let cached = CachedStatvfs::default();
        assert!(cached.free(&dir.path().join("missing")).is_err());
        let first = cached.free(dir.path()).expect("first read");
        assert!(first > 0);
        // Mutate the cached byte count in place to prove a second call within TTL hits the cache.
        if let Some((_, _, bytes)) =
            &mut *cached.cache.lock().unwrap_or_else(PoisonError::into_inner)
        {
            *bytes = 42;
        }
        assert_eq!(cached.free(dir.path()).expect("cached read"), 42);
        // Different path bypasses the cached entry.
        assert_ne!(cached.free(Path::new("/")).expect("other path read"), 42);
    }
}
