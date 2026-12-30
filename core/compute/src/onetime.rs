//! One-time delivery wrapper for values handed once to a live caller that must never be
//! persisted, logged, or formatted.

use std::fmt;

use serde::{Serialize, Serializer};

use crate::REDACTED;

/// A value delivered once to a live caller and never journaled.
///
/// [`Serialize`] always writes `"[REDACTED]"`, [`fmt::Debug`] writes `OneTime([REDACTED])`,
/// and only [`OneTime::expose_once`] yields the inner value, consuming the wrapper.
#[repr(transparent)]
pub struct OneTime<T>(T);

impl<T> OneTime<T> {
    /// Wraps a value for single-use delivery.
    #[must_use]
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Consumes the wrapper and returns the inner value for its one-time live delivery.
    #[must_use]
    pub fn expose_once(self) -> T {
        self.0
    }
}

impl<T> Serialize for OneTime<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(REDACTED)
    }
}

impl<T> fmt::Debug for OneTime<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OneTime({REDACTED})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onetime_redacts_debug_and_serialize_but_exposes_once() {
        let token = OneTime::new("swg_secret_token_abc123".to_owned());
        assert_eq!(format!("{token:?}"), "OneTime([REDACTED])");
        let serialized = serde_json::to_value(&token).unwrap();
        assert_eq!(serialized, serde_json::json!("[REDACTED]"));
        assert_eq!(token.expose_once(), "swg_secret_token_abc123");
    }
}
