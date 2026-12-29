//! Safe Unix signal registration for cooperative process-group cancellation.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::ToolsError;

/// Registers `SIGINT`, `SIGTERM`, and `SIGHUP` on Unix to flip `cancel` to `true`.
#[cfg(unix)]
pub fn install_cancel_signals(cancel: Arc<AtomicBool>) -> Result<(), ToolsError> {
    use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
    for sig in [SIGINT, SIGTERM, SIGHUP] {
        signal_hook::flag::register(sig, Arc::clone(&cancel))
            .map_err(|e| ToolsError::Message(format!("register signal {sig}: {e}")))?;
    }
    Ok(())
}

/// Non-Unix no-op stub.
#[cfg(not(unix))]
pub fn install_cancel_signals(_cancel: Arc<AtomicBool>) -> Result<(), ToolsError> {
    Ok(())
}
