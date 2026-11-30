//! The call the fake makes after each effect its truth ledger records, so a test harness
//! waiting for a count is woken by the effect rather than polling the ledger.

use std::sync::Arc;

use crate::state::{State, TrueEffect};

/// What the fake calls after each effect it records in its ledger.
#[derive(Clone, Default)]
pub(crate) struct OnEffect(Option<Arc<dyn Fn() + Send + Sync>>);

impl std::fmt::Debug for OnEffect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "OnEffect(set)"
        } else {
            "OnEffect(none)"
        })
    }
}

impl State {
    /// Records `effect` in the ledger and tells whoever waits on the ledger.
    pub(crate) fn recorded(&mut self, effect: TrueEffect) {
        self.ledger.effects.push(effect);
        if let Some(on_effect) = &self.on_effect.0 {
            on_effect();
        }
    }

    pub(crate) fn on_effect(&mut self, call: Arc<dyn Fn() + Send + Sync>) {
        self.on_effect = OnEffect(Some(call));
    }
}
