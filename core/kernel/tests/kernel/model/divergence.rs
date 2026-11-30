//! The known divergences: each a case where the kernel today does not keep a promise the
//! design documents make. The model holds the documents' promise, and follows the kernel
//! only where an entry here recognises the case, so the comparison tolerates nothing else.
//! Each entry has a test that the divergence still occurs on its minimal sequence: the day
//! the kernel keeps the promise, that test fails, and the fixer deletes the entry.
//!
//! The names are cited by a core finding: grep for them.

use super::reference::Model;
use super::system::System;
use super::{Cap, play, tour};

/// One case where the kernel and the documents part.
#[derive(Debug)]
pub(super) struct Divergence {
    /// The name the finding cites.
    pub(super) name: &'static str,
    /// The documents that state the promise.
    pub(super) promise: &'static str,
    /// What the kernel does today.
    pub(super) today: &'static str,
    /// Whether an Operation of this capability, settled by this model transition, is the
    /// case.
    pub(super) recognises: fn(Cap, &'static str) -> bool,
    /// The shortest sequence that shows it, as a tour; its Operation is `k0`.
    pub(super) minimal: &'static str,
}

/// None today: F192's two, an interrupted non-replayable write and a lost answer of a write
/// that released the Lease of an unknown outcome, went when the kernel kept it.
pub(super) const KNOWN_DIVERGENCES: &[Divergence] = &[];

/// The divergence still occurs: the model follows the kernel on its minimal sequence only
/// through the entry, the kernel's journal shows the Lease released with the outcome
/// unknown, and without the entry the comparison fails on the Lease.
#[expect(
    dead_code,
    reason = "no divergence is known today; the next entry's test calls it"
)]
fn still_occurs(name: &str) {
    let divergence = KNOWN_DIVERGENCES
        .iter()
        .find(|d| d.name == name)
        .expect("a known divergence");
    let acts = tour(divergence.minimal);
    let mut model = Model::default();
    let mut kernel = System::new();
    if let Err(why) = play(&acts, &mut model, &mut kernel) {
        panic!("{name} no longer occurs as written; read its entry:\n{why}");
    }
    assert!(
        model.met().contains(name),
        "{name}: its minimal sequence no longer meets it"
    );
    let journal = kernel.journal(0);
    let unknown = journal
        .iter()
        .any(|line| line.starts_with("result failed outcome-unknown"));
    let released = journal
        .iter()
        .any(|line| line == "settled, 1 Lease released");
    assert!(
        unknown && released,
        "{name}: the kernel now keeps the promise ({}); delete the entry. Journal: {journal:#?}",
        divergence.promise
    );
    let others = KNOWN_DIVERGENCES
        .iter()
        .filter(|d| d.name != name)
        .collect();
    let mut strict = Model::following(others);
    let why = play(&acts, &mut strict, &mut System::new())
        .expect_err("without the entry the model holds the documents' promise");
    assert!(why.contains("leases:"), "{name}: {why}");
}

/// Every entry has its own test above.
#[test]
fn every_known_divergence_has_its_test() {
    let tested: [&str; 0] = [];
    let names: Vec<&str> = KNOWN_DIVERGENCES.iter().map(|d| d.name).collect();
    assert_eq!(names, tested);
    for divergence in KNOWN_DIVERGENCES {
        assert!(!divergence.promise.is_empty() && !divergence.today.is_empty());
    }
}
