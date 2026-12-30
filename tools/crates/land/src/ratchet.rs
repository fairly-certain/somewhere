//! Static-debt ratchet delegates to [`sw_scorecard::ratchet`].

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

pub use sw_scorecard::ratchet::{
    DiffEntry, LAND_SKIP_RATCHET_ENV, RatchetError, RatchetViolation, SKIP_RATCHET_ENV,
    skip_ratchet,
};

use crate::LandError;

/// Outcome distinguishing structured ratchet breaches from other errors.
#[derive(Debug)]
pub enum RatchetOrOther {
    /// Static-debt ratchet threshold regression.
    Ratchet(RatchetError),
    /// Git, I/O, parse, or cancellation failure.
    Other(LandError),
}

impl From<LandError> for RatchetOrOther {
    fn from(err: LandError) -> Self {
        Self::Other(err)
    }
}

impl From<sw_scorecard::ScorecardError> for RatchetOrOther {
    fn from(err: sw_scorecard::ScorecardError) -> Self {
        Self::Other(LandError::from(err))
    }
}

impl From<sw_scorecard::ratchet::RatchetOrOther> for RatchetOrOther {
    fn from(err: sw_scorecard::ratchet::RatchetOrOther) -> Self {
        match err {
            sw_scorecard::ratchet::RatchetOrOther::Ratchet(re) => Self::Ratchet(re),
            sw_scorecard::ratchet::RatchetOrOther::Other(se) => Self::Other(LandError::from(se)),
        }
    }
}

#[cfg(test)]
pub(crate) fn parse_git_diff_raw(out: &str) -> Result<Vec<DiffEntry>, LandError> {
    sw_scorecard::ratchet::parse_git_diff_raw(out).map_err(LandError::from)
}

/// Checks that the rebased branch in `dir` (`base..head`) does not strictly increase any
/// lower-is-better static-debt, exemption, bound, poll, or known-failure count above its limit.
pub fn check_static_debt_ratchet(
    dir: &Path,
    base: &str,
    head: &str,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), LandError> {
    sw_scorecard::ratchet::check_static_debt_ratchet(dir, base, head, out, cancel)
        .map_err(LandError::from)
}

pub(crate) fn check_ratchet(
    dir: &Path,
    base: &str,
    head: &str,
    working_tree: bool,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), RatchetOrOther> {
    sw_scorecard::ratchet::check_ratchet(dir, base, head, working_tree, out, cancel)
        .map_err(RatchetOrOther::from)
}
