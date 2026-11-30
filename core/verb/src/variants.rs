//! Variants: one handler type serving several verbs, as family-machines' lifecycle stages do,
//! each stage its own capability with its own effect class. A variant is a type that names
//! one verb's name, class and descriptor; the family writes its handler once, generic over
//! the variant, and [`variants!`](crate::variants) writes one variant type for each row of a
//! table. The class is a type for each verb, so the typestate still holds: a reconcilable
//! variant is not registered without its histories, and the handler's `Reconcile` impl is
//! written for the variants whose class is a reconcilable write.
//!
//! The handler's run-time fields, such as its instances or the stage it runs, stay on the
//! handler value. A descriptor that reads only the verb's own name needs no `self`; a
//! descriptor that needs a run-time field would make the registry's words depend on the
//! configuration, which no capability does today.

use crate::{Class, Described};

/// One verb of a family of verbs served by one handler type.
pub trait Variant: Send + Sync + 'static {
    /// The verb's name.
    const NAME: &'static str;
    /// The verb's effect class.
    type Class: Class;
    /// The verb's descriptor.
    fn describe() -> Described;
}

/// One variant type for each row: its doc comment, visibility and type name, then the
/// capability's name, its class and an expression for its descriptor.
///
/// ```
/// use sw_verb::{Described, ReconcilableWrite, RepeatableRead, Variant};
///
/// sw_verb::variants! {
///     /// The machine stage.
///     pub MachineStage = "machine.stage.machine.v1", ReconcilableWrite,
///         Described::new("Run the machine stage.", "Never directly: its lifecycle dispatches it.");
///     /// The database stage.
///     pub DatabaseStage = "machine.stage.database.v1", RepeatableRead,
///         Described::new("Run the database stage.", "Never directly: its lifecycle dispatches it.");
/// }
/// assert_eq!(MachineStage::NAME, "machine.stage.machine.v1");
/// ```
#[macro_export]
macro_rules! variants {
    ($($(#[$doc:meta])* $vis:vis $ty:ident = $name:literal, $class:ty, $describe:expr;)*) => {
        $(
            $(#[$doc])*
            #[derive(Debug)]
            $vis enum $ty {}

            impl $crate::Variant for $ty {
                const NAME: &'static str = $name;
                type Class = $class;
                fn describe() -> $crate::Described {
                    $describe
                }
            }
        )*
    };
}
