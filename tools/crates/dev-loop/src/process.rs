//! External command runners (`git` and `make smoke`) built on `sw_tools_core::process`.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use sw_tools_core::process::{CommandSpec, run_captured};
use sw_tools_core::time::monotonic_elapsed;

use crate::DevLoopError;

/// Runs `git <args>` in the current directory and returns raw stdout on success.
pub(crate) fn git_output(args: &[&str], cancel: &Arc<AtomicBool>) -> Result<String, DevLoopError> {
    let spec = CommandSpec::new("git")
        .args(args.iter().copied())
        .cancel(Arc::clone(cancel));
    let out = run_captured(&spec)?;
    if !out.success {
        return Err(DevLoopError::msg(format!(
            "git {}: exit {}: {}",
            args.join(" "),
            out.code,
            out.stderr_trimmed()
        )));
    }
    String::from_utf8(out.stdout).map_err(|e| {
        DevLoopError::msg(format!("git {}: invalid UTF-8 stdout: {e}", args.join(" ")))
    })
}

/// Returns a closure that times `make -C <root> smoke BASE=HEAD`, forwarding stdout and stderr
/// to `log`.
///
/// The child runs inside its own process group via `sw_tools_core::process::run_captured`.
pub(crate) fn smoke_runner<'a>(
    root: &'a Path,
    log: &'a mut dyn Write,
    cancel: Arc<AtomicBool>,
) -> Box<dyn FnMut() -> Result<Duration, DevLoopError> + 'a> {
    Box::new(move || {
        let root_str = root.to_string_lossy();
        let spec = CommandSpec::new("make")
            .args(["-C", root_str.as_ref(), "smoke", "BASE=HEAD"])
            .cancel(Arc::clone(&cancel));
        let began = monotonic_elapsed();
        let out = run_captured(&spec)?;
        let took = monotonic_elapsed().saturating_sub(began);
        let _ = log.write_all(&out.stdout);
        let _ = log.write_all(&out.stderr);
        if !out.success {
            return Err(DevLoopError::msg(format!(
                "make -C {} smoke BASE=HEAD: exit {}",
                root.display(),
                out.code
            )));
        }
        Ok(took)
    })
}
