//! Kernel errors (rust-workspace.md, "Errors"): [`KernelError`] wraps [`Refusal`], store
//! failures and (with `faults`) sweep kills. Pure refusal and effect error types live in
//! `forge-kernel-types`.

pub(crate) use sw_kernel_types::{
    Action, Code, EffectError, Refusal, RefusalDetail, UndoRefused, WhenBusyRefused,
};

/// Everything a kernel call can fail with.
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    /// An answer: nothing ran.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// The daemon's own failure. The kernel rebuilds its memory from the store before it
    /// answers again, so a failed transaction leaves nothing half-applied.
    #[error("store: {0}")]
    Store(#[from] sw_store::StoreError),
    /// A store row this build wrote and cannot read back.
    #[error("store row: {0}")]
    Corrupt(String),
    /// The sweep's kill at a journal boundary; never in a shipped build.
    #[cfg(feature = "faults")]
    #[error("killed after {:?} {} of {} ({})", .0.after, .0.seq, .0.key, .0.capability)]
    Killed(Box<crate::faults::Boundary>),
}

impl KernelError {
    /// The Forge reason for support and logs.
    pub fn reason(&self) -> &str {
        match self {
            KernelError::Refused(refusal) => refusal.reason.as_str(),
            KernelError::Store(error) => error.reason(),
            KernelError::Corrupt(_) => "SW_STORE_FAILED",
            #[cfg(feature = "faults")]
            KernelError::Killed(_) => "SW_KILLED",
        }
    }

    /// Extracts a caller [`Refusal`], returning `Err(self)` for any daemon-own failure.
    pub fn into_refusal(self) -> Result<Refusal, Self> {
        match self {
            Self::Refused(refusal) => Ok(refusal),
            other @ (Self::Store(_) | Self::Corrupt(_)) => Err(other),
            #[cfg(feature = "faults")]
            other @ Self::Killed(_) => Err(other),
        }
    }
}

impl From<rusqlite::Error> for KernelError {
    fn from(error: rusqlite::Error) -> Self {
        KernelError::Store(sw_store::StoreError::Statement(error))
    }
}
