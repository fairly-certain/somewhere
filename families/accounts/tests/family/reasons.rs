//! The accounts family's reasons as the composition root takes them: each reason's class and
//! its hint, the next action a client is told, printed by forge-verb. swd registers no
//! classes for this family, so each reads "unregistered", which the kernel treats as
//! transient.
use sw_family_accounts::HINTS;

// daemon/swd/src/serve.rs registers no classes of this family.
sw_golden::family_reasons_test!("accounts", &[], HINTS);
