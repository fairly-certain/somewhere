//! The workspace family's reasons as the composition root takes them: each reason's class
//! and its hint, the next action a client is told, printed by forge-verb. swd registers
//! no classes for the family, so every class reads "unregistered", which the kernel treats
//! as transient.
use sw_family_workspace::HINTS;

// daemon/swd/src/serve.rs registers no classes for the family.
sw_golden::family_reasons_test!("workspace", &[], HINTS);
