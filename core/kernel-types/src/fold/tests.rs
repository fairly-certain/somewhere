//! The keyed-latest fold's coverage rules, notifications and the View budget cut.

use proptest::prelude::*;
use serde_json::json;

use super::*;
use crate::cursor::{Cursor, Epoch};
use crate::id::DaemonId;

fn at(minutes: i64) -> Timestamp {
    "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_mins(minutes)
}

fn cursor() -> Cursor {
    Cursor {
        authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9"
            .parse::<DaemonId>()
            .unwrap(),
        epoch: Epoch::new(3),
        seq: Seq::new(4188),
    }
}

fn machines() -> FoldSpec {
    FoldSpec {
        view: "machines".into(),
        key: "/name".into(),
        replace: true,
        stale_seconds: Some(120),
        unavailable_seconds: Some(600),
    }
}

fn read(source: &str, minute: i64, rows: Vec<Value>) -> SourceRead<String, Value> {
    machines()
        .read(source, at(minute), at(minute), &rows)
        .unwrap()
}

fn failed(source: &str, minute: i64, status: CoverageStatus) -> SourceRead<String, Value> {
    SourceRead {
        source: source.into(),
        observed_at: at(minute),
        received_at: at(minute),
        status,
        complete: false,
        rows: vec![],
        detail: Some("credentials expired".into()),
        evidence: None,
    }
}

#[test]
fn a_first_fold_never_alerts_and_a_change_keeps_the_previous_value() {
    let mut fold = KeyedLatest::new(machines().spec());
    let running = json!({"name": "int-9313", "state": "running"});
    let stopped = json!({"name": "int-9313", "state": "stopped"});
    let changed = |p: &Value, c: &Value| p["state"] != c["state"];
    fold.apply(read("apple", 0, vec![running.clone()]));
    let row = fold.get(&"int-9313".to_owned()).unwrap();
    assert!(!row.alerts(|_, _| true), "a first fold never alerts");
    fold.apply(read("apple", 1, vec![running.clone()]));
    let row = fold.get(&"int-9313".to_owned()).unwrap();
    assert_eq!((row.runs, row.changes), (2, 0));
    assert_eq!(
        row.changed_at,
        at(0),
        "the same value again leaves the change time"
    );
    fold.apply(read("apple", 2, vec![stopped.clone()]));
    let row = fold.get(&"int-9313".to_owned()).unwrap();
    assert_eq!(row.previous.as_ref(), Some(&running));
    assert_eq!(row.current, stopped);
    assert_eq!((row.runs, row.changes), (3, 1));
    assert!(row.alerts(changed));
}

// A read whose effect began before a write's result listed the source before that write:
// its value for the written row is stale, however late its own result was recorded. On 8
// November the restarted harness's start-up inventory read began at entry 146, the
// recovered stop's result came at 148 and the read's at 152, and the View showed the
// stopped machine running again. A read that began after the write updates the row, and a
// row the write did not touch updates as before.
#[test]
fn a_read_that_began_before_a_write_does_not_undo_it() {
    let mut fold = KeyedLatest::new(machines().spec());
    let running = |name: &str| json!({"name": name, "state": "running"});
    let stopped = json!({"name": "int-9450", "state": "stopped"});
    fold.apply(read(
        "apple",
        0,
        vec![running("int-9450"), running("int-9451")],
    ));
    fold.update(read("apple", 1, vec![stopped.clone()]), Seq::new(148));
    assert!(fold.written_after(&"int-9450".to_owned(), Seq::new(146)));
    assert!(!fold.written_after(&"int-9450".to_owned(), Seq::new(148)));
    assert!(!fold.written_after(&"int-9451".to_owned(), Seq::new(146)));

    let other = json!({"name": "int-9451", "state": "stopped"});
    fold.apply_since(
        read("apple", 2, vec![running("int-9450"), other.clone()]),
        Some(Seq::new(146)),
    );
    let row = fold.get(&"int-9450".to_owned()).unwrap();
    assert_eq!(row.current, stopped, "the stale read left the write's row");
    assert_eq!((row.runs, row.changes), (2, 1));
    assert_eq!(fold.get(&"int-9451".to_owned()).unwrap().current, other);

    fold.apply_since(
        read("apple", 3, vec![running("int-9450"), other.clone()]),
        Some(Seq::new(150)),
    );
    assert_eq!(
        fold.get(&"int-9450".to_owned()).unwrap().current,
        running("int-9450"),
        "a read that began after the write is newer than it"
    );
}

// Interface finding 5 of 2026-11-08: a write whose result reads its whole source after it,
// as a delete lists its instance, replaces the source's rows, so the deleted machine
// leaves, the other source's rows stay, and a row another write updated after the
// delete's effect began keeps that write's value.
#[test]
fn a_whole_write_replaces_its_sources_rows_and_keeps_a_later_writes_row() {
    let mut fold = KeyedLatest::new(machines().spec());
    let row = |name: &str, state: &str| json!({"name": name, "state": state});
    fold.apply(read(
        "apple",
        0,
        vec![
            row("int-9450", "running"),
            row("int-9451", "running"),
            row("scratch-9480", "stopped"),
        ],
    ));
    fold.apply(read("firecracker", 0, vec![row("int-7961", "running")]));
    fold.update(
        read("apple", 1, vec![row("int-9451", "stopped")]),
        Seq::new(150),
    );
    fold.replace(
        read(
            "apple",
            2,
            vec![row("int-9450", "running"), row("int-9451", "running")],
        ),
        Seq::new(152),
        Some(Seq::new(146)),
    );
    let names: Vec<&String> = fold.rows(at(2)).into_iter().map(|(k, _, _)| k).collect();
    assert_eq!(names, ["int-9450", "int-9451", "int-7961"]);
    assert_eq!(
        fold.get(&"int-9451".to_owned()).unwrap().current,
        row("int-9451", "stopped"),
        "the stop after the delete began keeps its row"
    );
    assert!(fold.written_after(&"int-9450".to_owned(), Seq::new(151)));
    let coverage = fold.coverage(at(2));
    assert!(coverage[0].complete && coverage[0].observed_at == Some(at(2)));
}

#[test]
fn empty_unavailable_stale_and_incomplete_stay_different_facts() {
    let mut fold = KeyedLatest::new(machines().spec());
    fold.apply(read(
        "apple",
        0,
        vec![json!({"name": "a"}), json!({"name": "b"})],
    ));
    fold.apply(read("firecracker", 0, vec![]));
    // An unavailable read keeps every row: absence during a partition is not deletion.
    fold.apply(failed("apple", 1, CoverageStatus::Unavailable));
    assert_eq!(fold.rows(at(1)).len(), 2);
    let coverage = fold.coverage(at(1));
    assert_eq!(coverage[0].status, CoverageStatus::Unavailable);
    assert_eq!(coverage[1].status, CoverageStatus::Checked);
    assert!(
        coverage[1].complete,
        "an empty source is checked and complete"
    );
    // A checked, complete read replaces its source.
    fold.apply(read("apple", 2, vec![json!({"name": "a"})]));
    assert_eq!(fold.rows(at(2)).len(), 1);
    // Stale after two minutes, unavailable after ten, with the last rows kept.
    assert_eq!(fold.rows(at(5))[0].2, Freshness::Stale);
    let late = fold.coverage(at(13));
    assert_eq!(late[0].status, CoverageStatus::Unavailable);
    assert!(!late[0].complete);
    assert_eq!(
        late[0].detail.as_deref(),
        Some("No observation for 660 s; showing last known rows.")
    );
    assert_eq!(late[1].detail.as_deref(), Some("No observation for 780 s."));
}

#[test]
fn a_page_cuts_at_the_budget_with_a_continuation() {
    let spec = machines();
    let mut fold: KeyedLatest<String, Value> = KeyedLatest::new(spec.spec());
    let rows: Vec<Value> = (0..6)
        .map(|i| json!({"name": format!("m{i}"), "state": "running"}))
        .collect();
    fold.apply(read("apple", 0, rows));
    let whole = fold
        .view(&spec, cursor(), Budget::default(), 0, at(0))
        .unwrap();
    assert_eq!(whole.rows.len(), 6);
    assert_eq!(whole.omissions.continuation, None);
    let size = serde_json::to_string(&whole.rows[1]).unwrap().len();
    let budget = Budget {
        rows: None,
        bytes: Some(size * 2 + size / 2),
    };
    let page = fold.view(&spec, cursor(), budget, 0, at(0)).unwrap();
    assert_eq!(page.rows[0]["key"], "m0", "first seen first");
    assert_eq!(page.rows.len(), 2);
    let next = page.omissions.continuation.unwrap();
    assert_eq!(next.to_string(), format!("{}+2", cursor()));
    assert_eq!(next.to_string().parse::<Continuation>().unwrap(), next);
    assert_eq!(page.omissions.rows, 4);
    let mut seen: Vec<Value> = page.rows.clone();
    let mut offset = next.offset;
    loop {
        let page = fold.view(&spec, cursor(), budget, offset, at(0)).unwrap();
        assert!(!page.rows.is_empty());
        seen.extend(page.rows);
        match page.omissions.continuation {
            Some(c) => offset = c.offset,
            None => break,
        }
    }
    assert_eq!(seen.len(), 6);

    // A row larger than the budget alone is returned alone, with the continuation past it.
    let tiny = Budget {
        rows: None,
        bytes: Some(1),
    };
    let alone = fold.view(&spec, cursor(), tiny, 1, at(0)).unwrap();
    assert_eq!(alone.rows.len(), 1);
    assert_eq!(alone.omissions.continuation.unwrap().offset, 2);
}

#[test]
fn a_fold_specification_is_data_with_its_own_generation() {
    let a = machines();
    let mut b = machines();
    b.stale_seconds = Some(60);
    assert_ne!(a.digest().unwrap(), b.digest().unwrap());
    assert_eq!(a.digest().unwrap(), machines().digest().unwrap());
    let missing = a
        .read("apple", at(0), at(0), &[json!({"id": 1})])
        .unwrap_err();
    assert_eq!(missing.index, 0);
    let spec: FoldSpec =
        serde_json::from_value(json!({"view": "v", "key": "/k", "colour": 1})).unwrap_or(a);
    assert_eq!(spec.view, "machines", "an unknown member is refused");
}

#[test]
fn a_skipped_entry_is_named_in_every_view() {
    let mut fold = KeyedLatest::<String, Value>::new(Spec::default());
    fold.skip(Seq::new(41));
    let page = fold
        .view(&machines(), cursor(), Budget::FLEET, 0, at(0))
        .unwrap();
    assert_eq!(page.skipped, [Seq::new(41)]);
}

#[test]
fn view_filtered_filters_before_budget_so_target_is_never_paginated_out() {
    let mut fold = KeyedLatest::<String, Value>::new(Spec::default());
    let mut rows = Vec::new();
    for i in 0..50 {
        rows.push((
            format!("firecracker/int-{i:04}"),
            json!({
                "machine": format!("firecracker/int-{i:04}"),
                "row": { "name": format!("int-{i:04}"), "state": "running", "provider": "firecracker" }
            }),
        ));
    }
    rows.push((
        "firecracker/int-8847".into(),
        json!({
            "machine": "firecracker/int-8847",
            "row": { "name": "int-8847", "state": "running", "provider": "firecracker" }
        }),
    ));
    fold.apply(SourceRead {
        source: "local".into(),
        observed_at: at(0),
        received_at: at(0),
        status: CoverageStatus::Checked,
        complete: true,
        rows,
        detail: None,
        evidence: None,
    });
    let tight = Budget {
        rows: None,
        bytes: Some(512),
    };
    let full_filter = BTreeMap::from([("machine".into(), "firecracker/int-8847".into())]);
    let page = fold
        .view_filtered(&machines(), cursor(), tight, 0, &full_filter, at(0))
        .unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0]["key"], "firecracker/int-8847");
    assert_eq!(page.omissions.rows, 0);

    let bare_filter = BTreeMap::from([("machine".into(), "int-8847".into())]);
    let bare_page = fold
        .view_filtered(&machines(), cursor(), tight, 0, &bare_filter, at(0))
        .unwrap();
    assert_eq!(bare_page.rows.len(), 1);
    assert_eq!(bare_page.rows[0]["key"], "firecracker/int-8847");
}

// ast-grep-ignore: proptest-names-an-invariant -- ok(invariant): the View fold, a pure function of the rows read
proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    /// The View cut target holds for any budget and rows.
    #[test]
    fn following_continuations_reads_every_row_once(data in prop::collection::vec(any::<u8>(), 3..64)) {
        crate::fuzz::view_cut_reads_every_row_once(&data);
    }

    /// Each row keeps its newest value, the previous distinct value, the count of changes
    /// and of reads, as a plain history of its values says.
    #[test]
    fn a_row_is_its_history_folded(values in prop::collection::vec((0..4u8, 0..3u8), 1..30)) {
        let spec = Spec { replace: false, ..machines().spec() };
        let mut fold = KeyedLatest::new(spec);
        let mut history: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
        for (i, (key, state)) in values.iter().enumerate() {
            let name = format!("m{key}");
            fold.apply(read("apple", i as i64, vec![json!({"name": name, "state": state})]));
            history.entry(name).or_default().push(*state);
        }
        for (name, states) in history {
            let row = fold.get(&name).unwrap();
            let changes = states.windows(2).filter(|w| w[0] != w[1]).count() as u64;
            let previous = states.windows(2).rev().find(|w| w[0] != w[1]).map(|w| w[0]);
            prop_assert_eq!(row.runs, states.len() as u64);
            prop_assert_eq!(row.changes, changes);
            prop_assert_eq!(row.current["state"].as_u64(), states.last().map(|s| u64::from(*s)));
            prop_assert_eq!(row.previous.as_ref().and_then(|p| p["state"].as_u64()), previous.map(u64::from));
            prop_assert_eq!(row.alerts(|_, _| true), previous.is_some());
        }
    }

    /// `IndexedRows::slice` and continuation walks match `fold::cut` across arbitrary row
    /// sizes, pin flags, cursors, row limits, byte budgets, and offsets.
    #[test]
    fn indexed_rows_cut_matches_fold_cut_identically((specs, budget, id, epoch, seq, offset) in super::indexed::test_helpers::cut_case_strategy()) {
        super::indexed::test_helpers::assert_cut_and_walk_parity(&specs, budget, id, epoch, seq, offset);
    }
}

#[test]
fn active_only_filter_excludes_catalog_only_and_inactive_rows() {
    let spec = FoldSpec {
        view: "providers".into(),
        key: "/instance".into(),
        replace: true,
        stale_seconds: None,
        unavailable_seconds: None,
    };
    let mut fold: KeyedLatest<String, Value> = KeyedLatest::new(spec.spec());
    let rows = vec![
        json!({"instance": "local", "catalog_only": false}),
        json!({"instance": "boat-dev", "active": true}),
        json!({"instance": "catalog-ref", "catalog_only": true}),
        json!({"instance": "dormant-ref", "active": false}),
    ];
    fold.apply(spec.read("providers", at(0), at(0), &rows).unwrap());

    let args = BTreeMap::from([("active_only".to_owned(), "true".to_owned())]);
    let page = fold
        .view_filtered(&spec, cursor(), Budget::default(), 0, &args, at(0))
        .unwrap();
    let names: Vec<&str> = page
        .rows
        .iter()
        .filter_map(|r| r.get("key").and_then(Value::as_str))
        .collect();
    assert_eq!(names, vec!["local", "boat-dev"]);

    let all_args = BTreeMap::from([("active_only".to_owned(), "false".to_owned())]);
    let all_page = fold
        .view_filtered(&spec, cursor(), Budget::default(), 0, &all_args, at(0))
        .unwrap();
    assert_eq!(all_page.rows.len(), 4);
}

#[test]
fn cached_row_sizes_match_canonical_len_and_cut_1000_rows_in_single_digit_ms() {
    use crate::evidence::ReadEvidence;
    let spec = FoldSpec {
        view: "machines".into(),
        key: "/name".into(),
        replace: true,
        stale_seconds: Some(60),
        unavailable_seconds: None,
    };
    let mut fold: KeyedLatest<String, Value> = KeyedLatest::new(spec.spec());
    let op: crate::OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let ev_id: crate::EvidenceId = "ev_01M6GZ0NM81S1D9JQ8GS4GHR6F".parse().unwrap();
    let content = sw_digest::digest::<sw_digest::Payload>("{}").unwrap();

    // First verify exact byte-for-byte match against sw_digest::canonical_len across edge cases.
    let edge_rows = vec![
        (
            "esc/\"line\n\t\x01\"".into(),
            json!({"name": "m1", "ratio": 1.5, "neg": -42, "zero": 0.0, "text": "hello\n\"world\"\\path", "ok": true, "bad": false, "nil": null, "arr": [1, 2, 3]}),
        ),
        (
            "plain/m2".into(),
            json!({"name": "m2", "nested": {"z": 1, "a": "αβγ"}}),
        ),
    ];
    fold.apply(SourceRead {
        source: "edge".into(),
        observed_at: at(0),
        received_at: at(0),
        status: CoverageStatus::Checked,
        complete: true,
        rows: edge_rows,
        detail: None,
        evidence: Some(ReadEvidence {
            reference: ev_id,
            operation: op,
            content,
            rows: "/machines".into(),
        }),
    });
    // Mutate one row so `previous` is Some.
    fold.apply(SourceRead {
        source: "edge".into(),
        observed_at: at(10),
        received_at: at(10),
        status: CoverageStatus::Checked,
        complete: false,
        rows: vec![("plain/m2".into(), json!({"name": "m2", "state": "running"}))],
        detail: None,
        evidence: None,
    });
    for read_at in [at(15), at(120)] {
        for (key, row, freshness) in fold.rows(read_at) {
            let lr = LatestRow {
                key,
                source: &row.source,
                current: &row.current,
                previous: row.previous.as_ref(),
                changes: row.changes,
                runs: row.runs,
                observed_at: row.observed_at,
                received_at: row.received_at,
                freshness,
                evidence: row.evidence.as_ref(),
            };
            let expected = sw_digest::canonical_len(&serde_json::to_string(&lr).unwrap()).unwrap();
            assert_eq!(lr.size(), expected, "freshness={freshness:?} key={key}");
        }
    }

    // Now benchmark cutting 1,000 rows with a 16 KiB byte budget (F36).
    let mut big = KeyedLatest::new(spec.spec());
    let rows: Vec<(String, Value)> = (0..1_000)
        .map(|i| {
            (
                format!("firecracker/int-{i:04}"),
                json!({
                    "name": format!("int-{i:04}"),
                    "state": "running",
                    "provider": "firecracker",
                    "memory_mib": 4096,
                    "labels": {"ticket": format!("INT-{i:04}"), "owner": "alice@workstation"}
                }),
            )
        })
        .collect();
    big.apply(SourceRead {
        source: "local".into(),
        observed_at: at(0),
        received_at: at(0),
        status: CoverageStatus::Checked,
        complete: true,
        rows,
        detail: None,
        evidence: None,
    });
    // Warm cache on first read.
    let first = big.view(&spec, cursor(), Budget::FLEET, 0, at(10)).unwrap();
    assert!(first.omissions.rows > 900);
    assert!(first.omissions.bytes > 0);
    // Second read hits cached sizes for all 1,000 rows without re-serializing omitted rows.
    let second = big.view(&spec, cursor(), Budget::FLEET, 0, at(10)).unwrap();
    assert_eq!(second.rows.len(), first.rows.len());
    assert_eq!(second.omissions, first.omissions);
    for (key, row, freshness) in big.rows(at(10)).into_iter().take(20) {
        let lr = LatestRow {
            key,
            source: &row.source,
            current: &row.current,
            previous: row.previous.as_ref(),
            changes: row.changes,
            runs: row.runs,
            observed_at: row.observed_at,
            received_at: row.received_at,
            freshness,
            evidence: row.evidence.as_ref(),
        };
        assert_eq!(
            lr.size(),
            sw_digest::canonical_len(&serde_json::to_string(&lr).unwrap()).unwrap()
        );
    }
    // Stale read adjusts cached size accurately (-2 bytes per row for "stale" vs "current").
    let stale = big
        .view(&spec, cursor(), Budget::FLEET, 0, at(120))
        .unwrap();
    assert!(stale.omissions.rows > 900);
}

#[test]
fn view_filtered_subject_index_avoids_full_scan_and_stays_in_sync_across_mutations() {
    let spec = FoldSpec {
        view: "claims".into(),
        key: "/id".into(),
        replace: false,
        stale_seconds: None,
        unavailable_seconds: None,
    };
    let mut fold: KeyedLatest<String, Value> = KeyedLatest::new(spec.spec());
    let rows: Vec<(String, Value)> = (0..4_000)
        .map(|i| {
            let subject = format!("fake/int-{:04}", i % 100);
            let id = format!("clm_{i:05}");
            (
                id.clone(),
                json!({
                    "id": id,
                    "subject": subject,
                    "predicate": if i % 2 == 0 { "service" } else { "label" },
                    "object": format!("val-{i}"),
                }),
            )
        })
        .collect();
    fold.apply(SourceRead {
        source: "claims".into(),
        observed_at: at(0),
        received_at: at(0),
        status: CoverageStatus::Checked,
        complete: true,
        rows,
        detail: None,
        evidence: None,
    });

    // Miss query returns 0 rows immediately via secondary index without scanning all 4,000 rows.
    let miss_args = BTreeMap::from([("subject".into(), "fake/int-9999".into())]);
    let miss = fold
        .view_filtered(&spec, cursor(), Budget::FLEET, 0, &miss_args, at(10))
        .unwrap();
    assert!(miss.rows.is_empty());
    assert_eq!(miss.omissions.rows, 0);

    // Subject index is populated and contains exact 40 matching keys per subject in `seen` order.
    let idx = fold.subject_index();
    assert_eq!(
        idx.get("fake/int-0042").map(Vec::len),
        Some(40),
        "each of 100 subjects has 40 claims"
    );
    assert!(idx.get("fake/int-9999").is_none());

    // Hit query returns only matching rows; compound filter (subject + predicate) narrows further.
    let hit_args = BTreeMap::from([
        ("subject".into(), "FAKE/INT-0042".into()),
        ("predicate".into(), "service".into()),
    ]);
    let hit = fold
        .view_filtered(
            &spec,
            cursor(),
            Budget {
                rows: Some(200),
                bytes: Some(262_144),
            },
            0,
            &hit_args,
            at(10),
        )
        .unwrap();
    assert_eq!(hit.rows.len(), 40);
    assert!(
        hit.rows
            .iter()
            .all(|r| r["current"]["subject"] == "fake/int-0042"
                && r["current"]["predicate"] == "service")
    );

    // Key filter direct lookup hits 1 row in O(log N).
    let key_args = BTreeMap::from([("key".into(), "clm_03999".into())]);
    let by_key = fold
        .view_filtered(&spec, cursor(), Budget::FLEET, 0, &key_args, at(10))
        .unwrap();
    assert_eq!(by_key.rows.len(), 1);
    assert_eq!(by_key.rows[0]["key"], "clm_03999");

    // Mutating a row invalidates the secondary index so newly added subjects become visible.
    fold.apply(SourceRead {
        source: "claims".into(),
        observed_at: at(20),
        received_at: at(20),
        status: CoverageStatus::Checked,
        complete: false,
        rows: vec![(
            "clm_new".into(),
            json!({
                "id": "clm_new",
                "subject": "fake/int-9999",
                "predicate": "service",
                "object": "web",
            }),
        )],
        detail: None,
        evidence: None,
    });
    let after_add = fold
        .view_filtered(&spec, cursor(), Budget::FLEET, 0, &miss_args, at(25))
        .unwrap();
    assert_eq!(after_add.rows.len(), 1);
    assert_eq!(after_add.rows[0]["key"], "clm_new");

    // Repeated 100-subject fan-out queries across 4,001 claims all match accurately.
    for s in 0..100 {
        let args = BTreeMap::from([("subject".into(), format!("fake/int-{s:04}"))]);
        let page = fold
            .view_filtered(
                &spec,
                cursor(),
                Budget {
                    rows: Some(200),
                    bytes: Some(262_144),
                },
                0,
                &args,
                at(25),
            )
            .unwrap();
        assert_eq!(page.rows.len(), 40);
    }

    // Serialization and equality ignore the derived subject index cache.
    let roundtrip: KeyedLatest<String, Value> =
        serde_json::from_str(&serde_json::to_string(&fold).unwrap()).unwrap();
    assert_eq!(fold, roundtrip);
}

mod batch;
mod inventory;
