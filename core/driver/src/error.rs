//! What an entry point answers when it does not answer its value.

pub use sw_compose::{CoreError, reason};

/// Converts a kernel error into a [`CoreError`], logging non-refusal daemon failures.
pub(crate) fn from_kernel(error: sw_kernel::KernelError) -> CoreError {
    match error.into_refusal() {
        Ok(refusal) => CoreError::Refused(Box::new(refusal)),
        Err(other) => {
            // The daemon's own failure, such as a commit into a full volume: logged at
            // error, which swd also writes to its standard error, since the log file
            // may sit on the very volume that failed (F51).
            tracing::error!(reason = other.reason(), error = %other, "daemon.failed");
            CoreError::Failed {
                reason: other.reason().to_owned(),
                message: other.to_string(),
            }
        }
    }
}
