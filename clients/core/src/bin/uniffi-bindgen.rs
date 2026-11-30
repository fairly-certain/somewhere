//! Generates the Swift bindings from the built library, with no global install.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
fn main() {
    uniffi::uniffi_bindgen_main()
}
