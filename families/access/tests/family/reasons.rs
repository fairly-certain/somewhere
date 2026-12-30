//! The access family's reasons as the composition root takes them: each reason's class from
//! `CLASSES` and its next action from `HINTS`, by reason. The composer keys both by reason, so
//! the order of each list is free and its members are not.
use sw_family_access::{CLASSES, HINTS};

// daemon/swd/src/serve.rs registers the family's CLASSES.
sw_golden::family_reasons_test!("access", CLASSES, HINTS);
