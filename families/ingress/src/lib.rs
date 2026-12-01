//! The ingress family: abstract `ServiceEndpoint` observation (`endpoints` View) and
//! Generation-bound bare `localhost:<port>` pins (`ingress.observe.v1`, `ingress.pin.v1`,
//! `ingress.unpin.v1`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

/// The adapter name every ingress capability registers under.
pub const ADAPTER: &str = "ingress";

/// The `endpoints` View folded from `ingress.observe.v1` and pin writes.
pub const VIEW: &str = "endpoints";
