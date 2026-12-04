//! Why `forged` stops or refuses to start.

use sw_kernel::{Code, EffectError, Reason, Refusal};

/// A reason `forged` ends with a failure, with its Forge reason.
#[derive(Debug, thiserror::Error)]
pub enum SwdError {
    #[error("SW_DAEMON_FLAGS: {0}")]
    Flags(String),
    #[error("SW_DAEMON_SOCKET: {0}")]
    Socket(String),
    #[error("SW_DAEMON_ACTIVATION: {0}")]
    Activation(String),
    #[error("{reason}: {message}")]
    Config {
        reason: &'static str,
        message: String,
    },
    #[error("SW_DAEMON_LOG: {0}")]
    Log(String),
    #[error("{0}")]
    Refused(Box<Refusal>),
    #[error("SW_DAEMON_FAILED: {0}")]
    Failed(String),
}

impl SwdError {
    /// The Forge reason, for the log and the exit message.
    pub fn reason(&self) -> String {
        match self {
            SwdError::Flags(_) => "SW_DAEMON_FLAGS".into(),
            SwdError::Socket(_) => "SW_DAEMON_SOCKET".into(),
            SwdError::Activation(_) => "SW_DAEMON_ACTIVATION".into(),
            SwdError::Config { reason, .. } => (*reason).into(),
            SwdError::Log(_) => "SW_DAEMON_LOG".into(),
            SwdError::Refused(refusal) => refusal.reason.to_string(),
            SwdError::Failed(_) => "SW_DAEMON_FAILED".into(),
        }
    }
}

impl From<sw_config::ConfigError> for SwdError {
    fn from(error: sw_config::ConfigError) -> Self {
        SwdError::Config {
            reason: error.reason,
            message: error.message,
        }
    }
}

impl From<sw_kernel::KernelError> for SwdError {
    fn from(error: sw_kernel::KernelError) -> Self {
        match error {
            sw_kernel::KernelError::Refused(refusal) => SwdError::Refused(Box::new(refusal)),
            other => SwdError::Failed(other.to_string()),
        }
    }
}

impl From<sw_core::CoreError> for SwdError {
    fn from(error: sw_core::CoreError) -> Self {
        match error {
            sw_core::CoreError::Refused(refusal) => SwdError::Refused(refusal),
            other => SwdError::Failed(other.to_string()),
        }
    }
}

/// A capability's failure that a retry does not mend, with its Forge reason.
pub(crate) fn err_failed(reason: Reason, message: String) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason,
        message,
        chain: Vec::new(),
        retryable: false,
    }
}
