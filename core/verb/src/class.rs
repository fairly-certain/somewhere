//! The four effect classes as types (kernel.md, the effect class table), so a verb names its
//! class once and the declaration follows from it. The set is sealed: it is the kernel's.

use std::sync::Arc;

use sw_kernel_types::{Effect, EffectClass, Execute};

mod sealed {
    pub trait Sealed {}
}

/// One of the kernel's effect classes.
pub trait Class: sealed::Sealed + Send + Sync + 'static {
    /// The class as the kernel names it.
    const CLASS: EffectClass;
}

/// A class that recovers with no lookup and so ships no interrupted history: every class
/// but a reconcilable write. A draft that needs it and lacks it is a reconcilable write
/// without its histories.
#[diagnostic::on_unimplemented(
    message = "a reconcilable write needs `.recovery(..)` before it is registered",
    label = "this draft has no interrupted histories",
    note = "give the draft its histories with `.recovery(sw_verb::Recovery::new(..))`"
)]
pub trait NoHistory: Class {
    /// The kernel's effect of this class, with `handler`.
    fn effect(handler: Arc<dyn Execute>) -> Effect;
}

/// Reads that may run again with no effect.
#[derive(Debug)]
pub enum RepeatableRead {}

/// Writes that bring the target to the same state however often they run.
#[derive(Debug)]
pub enum IdempotentWrite {}

/// Writes whose outcome is looked up by their attempt identity after a loss.
#[derive(Debug)]
pub enum ReconcilableWrite {}

/// Effects that are never run again.
#[derive(Debug)]
pub enum NonReplayable {}

impl sealed::Sealed for RepeatableRead {}
impl sealed::Sealed for IdempotentWrite {}
impl sealed::Sealed for ReconcilableWrite {}
impl sealed::Sealed for NonReplayable {}

impl Class for RepeatableRead {
    const CLASS: EffectClass = EffectClass::RepeatableRead;
}
impl Class for IdempotentWrite {
    const CLASS: EffectClass = EffectClass::IdempotentWrite;
}
impl Class for ReconcilableWrite {
    const CLASS: EffectClass = EffectClass::ReconcilableWrite;
}
impl Class for NonReplayable {
    const CLASS: EffectClass = EffectClass::NonReplayable;
}

impl NoHistory for RepeatableRead {
    fn effect(handler: Arc<dyn Execute>) -> Effect {
        Effect::RepeatableRead(handler)
    }
}
impl NoHistory for IdempotentWrite {
    fn effect(handler: Arc<dyn Execute>) -> Effect {
        Effect::IdempotentWrite(handler)
    }
}
impl NoHistory for NonReplayable {
    fn effect(handler: Arc<dyn Execute>) -> Effect {
        Effect::NonReplayable(handler)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The type of each kernel class: a new class of the kernel's fails this match until it
    /// has a type here.
    fn named(class: EffectClass) -> EffectClass {
        match class {
            EffectClass::RepeatableRead => RepeatableRead::CLASS,
            EffectClass::IdempotentWrite => IdempotentWrite::CLASS,
            EffectClass::ReconcilableWrite => ReconcilableWrite::CLASS,
            EffectClass::NonReplayable => NonReplayable::CLASS,
        }
    }

    #[test]
    fn each_kernel_class_has_its_type() {
        for class in [
            EffectClass::RepeatableRead,
            EffectClass::IdempotentWrite,
            EffectClass::ReconcilableWrite,
            EffectClass::NonReplayable,
        ] {
            assert_eq!(named(class), class);
        }
    }

    #[test]
    fn each_class_without_history_builds_its_own_effect() {
        struct Nothing;
        impl Execute for Nothing {
            fn execute<'a>(
                &'a self,
                _: sw_kernel_types::EffectCall<'a>,
            ) -> sw_kernel_types::EffectFuture<
                'a,
                Result<sw_kernel_types::Receipt, sw_kernel_types::EffectError>,
            > {
                Box::pin(std::future::pending())
            }
        }
        let handler: Arc<dyn Execute> = Arc::new(Nothing);
        assert_eq!(
            RepeatableRead::effect(handler.clone()).class(),
            RepeatableRead::CLASS
        );
        assert_eq!(
            IdempotentWrite::effect(handler.clone()).class(),
            IdempotentWrite::CLASS
        );
        assert_eq!(NonReplayable::effect(handler).class(), NonReplayable::CLASS);
    }
}
