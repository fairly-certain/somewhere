//! Short-path temporary home directory for conformance runs so Unix sockets stay
//! within the 108-byte `sun_path` limit even when `TMPDIR` is long.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::bail;

/// A home of the run's own, deleted when the run ends.
pub(crate) struct Home(pub(crate) PathBuf);

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn make_home() -> anyhow::Result<Home> {
    static N: AtomicU64 = AtomicU64::new(0);
    // Short, so every socket path under it stays within the 108 bytes a Unix socket takes.
    let tmp = std::env::temp_dir();
    let base = if cfg!(unix) && tmp.as_os_str().len() > 24 && Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        tmp
    };
    for _ in 0..100 {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = base.join(format!("fc{}{n}", std::process::id() % 100_000));
        if std::fs::create_dir(&dir).is_ok() {
            return Ok(Home(dir));
        }
    }
    bail!("no home could be made under {}", base.display())
}
