//! A machine's checkout (R2 commit 21; core-and-federation.md, "Concurrent workspace
//! access"): what a workspace writer reads and changes in one repository of a running
//! machine. The state of the working tree against its revision, a command run in it, the
//! content of paths in the tree or at a revision, and a write of paths. Like
//! [`Executor::run`], a checkout never starts a machine: one at rest answers
//! [`Reached::AtRest`] and nothing runs.
//!
//! The family's own trait since K1's phase 5: no provider kind fills it. The composition
//! root may give an instance a checkout of its own ([`crate::Settings::checkouts`]), as the
//! harness gives its fakes, and the family reaches any other by running git through the
//! instance's executor ([`crate::git`]).
//!
//! [`Executor::run`]: sw_compute::Executor::run

use std::collections::BTreeMap;

use jiff::SignedDuration;
use sw_kernel_types::EffectFuture;

use sw_compute::{GuestPath, ProviderError, RunOutput};

/// What a checkout call reached: the answer, or a machine at rest that it did not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reached<T> {
    Answered(T),
    AtRest { state: String },
}

/// One changed path as the working tree shows it against its revision: its two-letter
/// status and the digest of its content, none when the change deleted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathState {
    pub status: String,
    pub digest: Option<String>,
}

/// A repository's revision and every tracked and untracked change, ignored paths excluded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeState {
    pub revision: String,
    pub changed: BTreeMap<String, PathState>,
}

impl TreeState {
    /// The paths whose state differs between two readings: changed in one and not the
    /// other, or changed in both with another status or content.
    pub fn touched(&self, after: &TreeState) -> Vec<String> {
        let mut out: Vec<String> = self
            .changed
            .iter()
            .filter(|(p, s)| after.changed.get(*p) != Some(*s))
            .map(|(p, _)| p.clone())
            .chain(
                after
                    .changed
                    .keys()
                    .filter(|p| !self.changed.contains_key(*p))
                    .cloned(),
            )
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

/// Where a read of paths looks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadAt {
    /// The working tree as it is.
    Tree,
    /// The committed content at a revision.
    Revision(String),
}

/// The content of the paths a read asked for, none for an absent one, and whether every
/// present one fit within the limit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contents {
    pub files: BTreeMap<String, Option<Vec<u8>>>,
    pub complete: bool,
}

/// The content a write puts at each path, or none to remove it.
pub type Writes = BTreeMap<String, Option<Vec<u8>>>;

/// One repository of a running machine's checkout.
pub trait Checkout: Send + Sync {
    /// The repository's revision and changed paths.
    fn state<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
    ) -> EffectFuture<'a, Result<Reached<TreeState>, ProviderError>>;

    /// Runs one argument vector in the repository, never a shell string.
    fn run<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
        argv: Vec<String>,
        timeout: SignedDuration,
    ) -> EffectFuture<'a, Result<Reached<RunOutput>, ProviderError>>;

    /// The content of `paths`, stopping once more than `limit` bytes were read.
    fn read<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
        at: ReadAt,
        paths: Vec<String>,
        limit: usize,
    ) -> EffectFuture<'a, Result<Reached<Contents>, ProviderError>>;

    /// Puts each path's content, making its directory, or removes it.
    fn write<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
        writes: Writes,
    ) -> EffectFuture<'a, Result<Reached<()>, ProviderError>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(changed: &[(&str, &str, Option<&str>)]) -> TreeState {
        TreeState {
            revision: "abc".into(),
            changed: changed
                .iter()
                .map(|(p, s, d)| {
                    (
                        (*p).to_owned(),
                        PathState {
                            status: (*s).to_owned(),
                            digest: d.map(str::to_owned),
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn touched_paths_are_those_whose_state_moved() {
        let before = state(&[
            (" M", " M", Some("1")),
            ("a", " M", Some("2")),
            ("gone", " M", Some("3")),
        ]);
        let after = state(&[
            (" M", " M", Some("1")),
            ("a", " M", Some("9")),
            ("new", "??", Some("4")),
        ]);
        assert_eq!(before.touched(&after), ["a", "gone", "new"]);
    }
}
