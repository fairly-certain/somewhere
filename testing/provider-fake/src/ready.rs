//! The fake's readiness checklist: one step, which holds unless the instance's credentials
//! expired.

use sw_compute::{ProviderError, ReadinessReading, Ready};
use sw_kernel_types::EffectFuture;

use crate::Fake;

/// The fake's one readiness step.
pub const READY_STEP: &str = "fake-host";

impl Ready for Fake {
    fn steps(&self) -> Vec<String> {
        vec![READY_STEP.to_owned()]
    }

    fn check<'a>(
        &'a self,
        step: &'a str,
    ) -> EffectFuture<'a, Result<ReadinessReading, ProviderError>> {
        Box::pin(async move {
            let state = self.lock();
            Ok(match (&state.expired, step) {
                (Some(error), _) => ReadinessReading {
                    holds: false,
                    detail: error.clone(),
                    fix: None,
                },
                (None, READY_STEP) => ReadinessReading {
                    holds: true,
                    detail: format!("the fake host {} answers", state.name),
                    fix: None,
                },
                (None, other) => ReadinessReading {
                    holds: false,
                    detail: format!("the fake host has no step {other}"),
                    fix: None,
                },
            })
        })
    }
}
