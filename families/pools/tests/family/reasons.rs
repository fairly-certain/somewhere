//! The pools family's reasons as the composition root takes them: each reason's class, which
//! decides whether a recurring read reads again, and its hint, the next action a client is
//! told, printed by forge-verb.
use sw_family_pools::{CLASSES, HINTS};

// daemon/swd/src/serve.rs registers the family's CLASSES.
sw_golden::family_reasons_test!("pools", CLASSES, HINTS);
