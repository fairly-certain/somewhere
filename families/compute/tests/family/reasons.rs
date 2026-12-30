//! The compute family's reasons as the composition root takes them: each reason's class, which
//! decides whether a recurring read reads again, and its hint, the next action a client is
//! told, printed by forge-verb.
use sw_family_compute::HINTS;

// daemon/swd/src/serve.rs registers no classes of this family, so each of its reasons
// reads "unregistered", which the kernel treats as transient.
sw_golden::family_reasons_test!("compute", &[], HINTS);
