//! [`reasons!`](crate::reasons): one table of a family's reasons, in place of the three lists
//! a family kept by hand: each reason's constant, whether it can pass with nothing changed
//! by the caller, and the next action it names when the site that raised it named none.

/// A family's reasons, one row each: its doc comment, its name, `permanent` or `transient`,
/// and its hint. It writes a `pub const` [`Reason`](sw_kernel_types::Reason) for each, and
/// `CLASSES` and `HINTS` for the composition root, in the table's order. A hint over 240
/// bytes fails to compile ([`sw_kernel_types::next::hint`]).
///
/// A family whose classes the composition root does not register (`composer.classes(..)` in
/// `daemon/swd/src/serve.rs`) writes its rows with no class, `NAME => "hint"`: the table
/// then writes the constants and `HINTS` and no `CLASSES`, since a class nothing registers is
/// one the kernel never reads, and every reason of such a family is transient to it. Choosing
/// a class there would be a change of behaviour, and the owner's.
///
/// ```
/// mod reason {
///     sw_verb::reasons! {
///         /// A call names a pool nothing configures.
///         SW_EXAMPLE_UNKNOWN: permanent => "Read the pool View for the pools configured.",
///         /// The daemon did not answer.
///         SW_EXAMPLE_DAEMON: transient => "Retry the same call with the same key.",
///     }
/// }
/// assert_eq!(reason::SW_EXAMPLE_UNKNOWN.as_str(), "SW_EXAMPLE_UNKNOWN");
/// assert_eq!(reason::CLASSES.len(), 2);
/// assert_eq!(reason::HINTS.len(), 2);
///
/// mod unclassed {
///     sw_verb::reasons! {
///         /// The account store did not answer.
///         SW_EXAMPLE_STORE => "Retry the same call once the store answers.",
///     }
/// }
/// assert_eq!(unclassed::HINTS.len(), 1);
/// ```
///
/// A table may mix the two forms, for a family whose classes the composition root registers
/// and that has a reason it never classified: a row with no class is written to the
/// constants and `HINTS` and not to `CLASSES`, so the kernel reads it as transient, as it did.
/// `CLASSES` and `HINTS` keep the table's order.
///
/// ```
/// mod mixed {
///     sw_verb::reasons! {
///         /// A machine name that does not read.
///         SW_EXAMPLE_NAME: permanent => "Read the machines View for the names.",
///         /// A create names a machine that exists.
///         SW_EXAMPLE_EXISTS => "Start the existing machine instead.",
///         /// The machine is stopped.
///         SW_EXAMPLE_STOPPED: transient => "Start the machine, then retry.",
///     }
/// }
/// assert_eq!(mixed::SW_EXAMPLE_EXISTS.as_str(), "SW_EXAMPLE_EXISTS");
/// assert_eq!(mixed::CLASSES.len(), 2);
/// assert_eq!(mixed::HINTS.len(), 3);
/// assert_eq!(mixed::HINTS[1].reason, "SW_EXAMPLE_EXISTS");
/// ```
///
/// The form with no class writes no `CLASSES`:
///
/// ```compile_fail,E0425
/// mod unclassed {
///     sw_verb::reasons! {
///         /// The account store did not answer.
///         SW_EXAMPLE_STORE => "Retry the same call once the store answers.",
///     }
/// }
/// let _ = unclassed::CLASSES;
/// ```
#[macro_export]
macro_rules! reasons {
    ($($(#[$doc:meta])* $name:ident => $next:literal),* $(,)?) => {
        $(
            $(#[$doc])*
            pub const $name: $crate::__private::Reason =
                $crate::__private::Reason::new(stringify!($name));
        )*
        /// The next action each of the reasons names when the site that raised it named none.
        pub const HINTS: &[$crate::__private::Hint] =
            &[$($crate::__private::hint(stringify!($name), $next)),*];
    };
    ($($(#[$doc:meta])* $name:ident : $class:ident => $next:literal),* $(,)?) => {
        $(
            $(#[$doc])*
            pub const $name: $crate::__private::Reason =
                $crate::__private::Reason::new(stringify!($name));
        )*
        /// Whether each of the reasons can pass with nothing changed by the caller.
        pub const CLASSES: &[$crate::__private::Class] =
            &[$($crate::__private::$class($name)),*];
        /// The next action each of the reasons names when the site that raised it named none.
        pub const HINTS: &[$crate::__private::Hint] =
            &[$($crate::__private::hint(stringify!($name), $next)),*];
    };
    // A table with rows of both forms: each row is read in turn, its constant, its class if
    // it has one and its hint gathered, and the whole written at the end.
    (@rows [$($consts:tt)*] [$($classes:tt)*] [$($hints:tt)*]) => {
        $($consts)*
        /// Whether each of the reasons that has a class can pass with nothing changed by the
        /// caller.
        pub const CLASSES: &[$crate::__private::Class] = &[$($classes)*];
        /// The next action each of the reasons names when the site that raised it named none.
        pub const HINTS: &[$crate::__private::Hint] = &[$($hints)*];
    };
    (@rows [$($consts:tt)*] [$($classes:tt)*] [$($hints:tt)*]
        $(#[$doc:meta])* $name:ident : $class:ident => $next:literal $(, $($rest:tt)*)?) => {
        $crate::reasons! { @rows
            [$($consts)*
                $(#[$doc])*
                pub const $name: $crate::__private::Reason =
                    $crate::__private::Reason::new(stringify!($name));]
            [$($classes)* $crate::__private::$class($name),]
            [$($hints)* $crate::__private::hint(stringify!($name), $next),]
            $($($rest)*)?
        }
    };
    (@rows [$($consts:tt)*] [$($classes:tt)*] [$($hints:tt)*]
        $(#[$doc:meta])* $name:ident => $next:literal $(, $($rest:tt)*)?) => {
        $crate::reasons! { @rows
            [$($consts)*
                $(#[$doc])*
                pub const $name: $crate::__private::Reason =
                    $crate::__private::Reason::new(stringify!($name));]
            [$($classes)*]
            [$($hints)* $crate::__private::hint(stringify!($name), $next),]
            $($($rest)*)?
        }
    };
    (@rows $($bad:tt)*) => {
        ::core::compile_error!(
            "a reasons! row is `NAME: permanent => \"hint\"`, `NAME: transient => \"hint\"` or `NAME => \"hint\"`"
        );
    };
    ($($rows:tt)+) => {
        $crate::reasons! { @rows [] [] [] $($rows)+ }
    };
}

/// Formats a family's `CLASSES` and `HINTS` as the canonical pretty JSON snapshot string
/// with a trailing newline, panicking if any reason is listed twice.
pub fn snapshot(
    classes: &[sw_kernel_types::reason::Class],
    hints: &[sw_kernel_types::next::Hint],
) -> String {
    let by_reason = crate::snapshot::reasons(classes, hints).unwrap_or_else(|e| panic!("{e}"));
    let mut text = serde_json::to_string_pretty(&by_reason)
        .unwrap_or_else(|e| panic!("serialize reasons snapshot: {e}"));
    text.push('\n');
    text
}
