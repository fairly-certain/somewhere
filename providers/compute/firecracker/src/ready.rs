//! The Firecracker kind's readiness checklist: whether `sw-machined` answers a protocol and
//! capabilities this build knows. The machines family lists the lifecycle program's own step
//! after it, for an instance the composition root gives the program.

use sw_compute::{ProviderError, ReadinessReading, Ready};
use sw_kernel_types::EffectFuture;

use crate::client::Runtime;

/// The readiness step.
pub const STEP_RUNTIME: &str = "firecracker-runtime";

/// The instance's checklist, over the runtime's socket.
pub(crate) struct Checklist {
    pub(crate) runtime: Runtime,
}

impl Ready for Checklist {
    fn steps(&self) -> Vec<String> {
        vec![STEP_RUNTIME.to_owned()]
    }

    fn check<'a>(
        &'a self,
        step: &'a str,
    ) -> EffectFuture<'a, Result<ReadinessReading, ProviderError>> {
        Box::pin(async move {
            Ok(match step {
                STEP_RUNTIME => match self.runtime.known(None).await {
                    Ok(status) => ReadinessReading {
                        holds: true,
                        detail: format!(
                            "sw-machined answers protocol {} with {} capabilities",
                            status.protocol,
                            status.capabilities.len()
                        ),
                        fix: None,
                    },
                    Err(error) => ReadinessReading {
                        holds: false,
                        detail: format!("sw-machined does not answer: {error}"),
                        fix: Some("sw-machined host runtime install".into()),
                    },
                },
                other => ReadinessReading {
                    holds: false,
                    detail: format!("the Firecracker kind has no step {other}"),
                    fix: None,
                },
            })
        })
    }
}
