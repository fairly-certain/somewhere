//! The machines family's reasons as the composition root takes them: each reason's class,
//! which decides whether a recurring read reads again, and its hint, the next action a client
//! is told, printed by forge-verb. daemon/swd/src/serve.rs registers this family's
//! classes, so they are passed. `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p forge-family-machines
//! --test reasons` rewrites tests/reasons.json; a conversion never does.
use sw_family_machines::{CLASSES, HINTS};

#[test]
fn every_reason_class_and_hint_is_the_snapshot_committed() {
    let reasons = sw_verb::snapshot::reasons(CLASSES, HINTS).expect("each reason once");
    let mut text = serde_json::to_string_pretty(&reasons).expect("reasons snapshot");
    text.push('\n');
    // Note: sw_golden::family_reasons_test! currently references sw_verb::reasons::snapshot
    // instead of sw_verb::snapshot::reasons; call bless_or_compare directly until that macro is fixed.
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/reasons.json",
        &text,
        "the machines family's reasons",
    );
}
