//! The compute family's reasons as the composition root takes them: each reason's class, which
//! decides whether a recurring read reads again, and its hint, the next action a client is
//! told, printed by forge-verb. `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p forge-family-compute
//! --test reasons` rewrites tests/reasons.json; a conversion never does.
use std::path::PathBuf;

use sw_family_compute::HINTS;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

#[test]
fn every_reason_class_and_hint_is_the_snapshot_committed() {
    // daemon/swd/src/serve.rs registers no classes of this family, so each of its reasons
    // reads "unregistered", which the kernel treats as transient.
    let reasons = sw_verb::snapshot::reasons(&[], HINTS).expect("each reason once");
    let mut text = serde_json::to_string_pretty(&reasons).expect("the snapshot");
    text.push('\n');
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/reasons.json");
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("the snapshot is written");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "the compute family's reasons differ from tests/reasons.json: a reason's class decides \
         whether a recurring read reads again, and its hint is what a client is told to do \
         next. Keep them as they were; a meant change is the owner's, after which `{BLESS}=1 \
         cargo test -p forge-family-compute --test reasons` rewrites the snapshot.\nnow:\n{text}"
    );
}
