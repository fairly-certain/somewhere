//! What an entry point answers when it does not answer its value.

use sw_kernel_types::{Code, Refusal};

/// The reasons core writes.
pub mod reason {
    use sw_kernel_types::Reason;

    /// The driver's queue is full: nothing was sent, and the caller may try again.
    pub const SW_DAEMON_BUSY: Reason = Reason::new("SW_DAEMON_BUSY");
    /// An effect panicked; its Operation ends with this reason.
    pub const SW_EFFECT_PANICKED: Reason = Reason::new("SW_EFFECT_PANICKED");
    /// The driver has stopped: the daemon gave way or failed.
    pub const SW_DAEMON_STOPPED: Reason = Reason::new("SW_DAEMON_STOPPED");
    /// A target no View row names.
    pub const SW_TARGET_UNKNOWN: Reason = Reason::new("SW_TARGET_UNKNOWN");
    /// A target another daemon owns.
    pub const SW_TARGET_REMOTE: Reason = Reason::new("SW_TARGET_REMOTE");
    /// A machine whose instance has no raw output reader.
    pub const SW_OUTPUT_UNREAD: Reason = Reason::new("SW_OUTPUT_UNREAD");

    /// The next action of each reason core writes.
    pub const HINTS: &[sw_kernel_types::next::Hint] = &[
        sw_kernel_types::next::hint(
            "SW_DAEMON_BUSY",
            "Retry the same call with the same key in a moment: nothing was sent.",
        ),
        sw_kernel_types::next::hint(
            "SW_EFFECT_PANICKED",
            "Read sw://views/operation?operation=<op_ID> for its journal and note it with kernel.operation.note.v1; the daemon View names the log that holds the panic.",
        ),
        sw_kernel_types::next::hint(
            "SW_DAEMON_STOPPED",
            "Retry the same call with the same key: the next connection starts swd again. If it fails twice, sw daemon status names the log.",
        ),
        sw_kernel_types::next::hint(
            "SW_TARGET_UNKNOWN",
            "Read the machines View for the names this daemon knows, and name the machine as provider/name as it shows.",
        ),
        sw_kernel_types::next::hint(
            "SW_TARGET_REMOTE",
            "Read the machines View for the daemon that owns it, and send the call to that daemon.",
        ),
        sw_kernel_types::next::hint(
            "SW_OUTPUT_UNREAD",
            "Read the machine's facts with facts.observe.v1, or run a diagnosis capability on it, instead of reading its raw output.",
        ),
    ];

    /// Every reason core writes, for the test that lists them.
    pub const ALL: &[Reason] = &[
        SW_DAEMON_BUSY,
        SW_EFFECT_PANICKED,
        SW_DAEMON_STOPPED,
        SW_TARGET_UNKNOWN,
        SW_TARGET_REMOTE,
        SW_OUTPUT_UNREAD,
    ];
}

/// Why an entry point did not answer its value.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum CoreError {
    /// An answer: nothing ran.
    #[error(transparent)]
    Refused(Box<Refusal>),
    /// The daemon's own failure, such as its store.
    #[error("{reason}: {message}")]
    Failed { reason: String, message: String },
}

impl CoreError {
    /// The refusal a full queue answers.
    pub fn busy() -> Self {
        CoreError::Refused(Box::new(
            Refusal::new(
                Code::BudgetExceeded,
                reason::SW_DAEMON_BUSY,
                "the daemon has more requests queued than it takes; nothing was sent",
            )
            .retryable(),
        ))
    }

    /// The refusal every call answers once the driver has stopped.
    pub fn stopped() -> Self {
        CoreError::Refused(Box::new(
            Refusal::new(
                Code::AuthorityUnavailable,
                reason::SW_DAEMON_STOPPED,
                "the daemon has stopped; the next connection starts it again",
            )
            .retryable(),
        ))
    }

    pub fn refusal(&self) -> Option<&Refusal> {
        match self {
            CoreError::Refused(refusal) => Some(refusal),
            CoreError::Failed { .. } => None,
        }
    }
}

impl From<Refusal> for CoreError {
    fn from(refusal: Refusal) -> Self {
        CoreError::Refused(Box::new(refusal))
    }
}
