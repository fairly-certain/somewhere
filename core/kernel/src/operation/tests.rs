use super::*;
use crate::attempt::RestartLimit;
use crate::cursor::Seq;
use crate::state::EffectClass;

const JOURNAL: &str = include_str!(
    "../../../../docs/proposals/forge/core-platform/fixtures/journal-start-machine.jsonl"
);

fn journal() -> Vec<Entry> {
    JOURNAL
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn the_fixture_journal_folds_into_a_succeeded_start() {
    let op = fold(&journal()).unwrap();
    assert_eq!(op.capability.as_str(), "machine.start.v1");
    assert_eq!(op.state, OperationState::Settled(Terminal::Succeeded));
    assert_eq!(op.effect, EffectClass::ReconcilableWrite);
    assert_eq!(op.pinned.resource, Some(14));
    assert_eq!(op.restarts, RestartCount::ZERO);
    assert_eq!(op.restart_limit, RestartLimit::default());
    assert!(op.leases.is_empty(), "settled releases every Lease");
    assert_eq!(op.cursor, Seq::new(4183));
    assert_eq!(op.published, ["machines", "operation"]);
    assert_eq!(op.result.as_ref().unwrap().summary, "int-9313 is running.");
    assert_eq!(op.receipts.len(), 1);
    assert_eq!(op.last.kind, EntryKind::Settled);
}

#[test]
fn every_prefix_of_the_journal_folds_to_its_live_state() {
    let entries = journal();
    let states: Vec<&str> = (2..=entries.len())
        .map(|n| fold(&entries[..n]).unwrap().state.as_str())
        .collect();
    assert_eq!(
        states,
        [
            "accepted",
            "running",
            "running",
            "completing",
            "completing",
            "succeeded"
        ]
    );
}

#[test]
fn entries_out_of_order_are_unreadable() {
    let entries = journal();
    let mut swapped = entries.clone();
    swapped.swap(0, 1);
    assert!(fold(&swapped).is_err());
    let skip_begun: Vec<Entry> = entries
        .iter()
        .filter(|e| e.kind() != EntryKind::EffectBegun)
        .cloned()
        .collect();
    let error = fold(&skip_begun).unwrap_err();
    assert_eq!(error.reason, reason::SW_JOURNAL_ORDER);
    let mut twice = entries.clone();
    let mut again = entries[6].clone();
    again.seq = Seq::new(5000);
    twice.push(again);
    assert!(fold(&twice).is_err(), "settled twice");
    assert!(fold(&entries[..1]).is_err());
}
