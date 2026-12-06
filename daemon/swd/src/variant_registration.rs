//! Registers typed variants that still use the existing wire schemas and handlers.

use std::sync::Arc;

use sw_kernel::describe::Describe;
use sw_kernel::{Effect, Execute};
use sw_verb::{NoHistory, Variant};

pub(crate) struct VariantRegistration {
    pub(crate) name: &'static str,
    effect: fn(Arc<dyn Execute>) -> Effect,
    describe: fn() -> Describe,
}

impl VariantRegistration {
    pub(crate) fn of<V: Variant>() -> Self
    where
        V::Class: NoHistory,
    {
        Self {
            name: V::NAME,
            effect: V::Class::effect,
            describe: || V::describe().into(),
        }
    }

    pub(crate) fn effect(&self, handler: Arc<dyn Execute>) -> Effect {
        (self.effect)(handler)
    }

    pub(crate) fn describe(&self) -> Describe {
        (self.describe)()
    }
}
