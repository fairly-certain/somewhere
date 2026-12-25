//! `order=newest` on the built-in `operations` View: what changed last comes first, paging back
//! with `before_seq` reaches every Operation once, and a read of what is running now never scans
//! the journal.

use std::collections::BTreeMap;

use jiff::Timestamp;
use sw_kernel::{Budget, Kernel, OperationId, Refusal, ViewPage, ViewRequest, reason};

use crate::operations_view::{accept_one, open_kernel, submit_one};

fn now() -> Timestamp {
    "2026-12-25T00:00:00Z".parse().expect("ts")
}

fn read(kernel: &Kernel, arguments: &[(&str, &str)]) -> Result<ViewPage, Refusal> {
    kernel.view(
        ViewRequest {
            view: "operations".into(),
            arguments: arguments
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<BTreeMap<_, _>>(),
            ..ViewRequest::default()
        },
        now(),
    )
}

fn ids(page: &ViewPage) -> Vec<String> {
    page.rows
        .iter()
        .map(|r| r["id"].as_str().expect("id").to_owned())
        .collect()
}

fn argument<'a>(page: &'a ViewPage, name: &str) -> &'a serde_json::Value {
    &page.arguments.as_ref().expect("arguments")[name]
}

/// Every page from the newest back, each read with the one before's `scan_seq`.
fn walk_back(kernel: &Kernel, filter: &[(&str, &str)]) -> Vec<Vec<String>> {
    let mut pages = Vec::new();
    let mut before: Option<String> = None;
    loop {
        let mut arguments = vec![("order", "newest")];
        arguments.extend_from_slice(filter);
        if let Some(before) = &before {
            arguments.push(("before_seq", before));
        }
        let page = read(kernel, &arguments).expect("page");
        pages.push(ids(&page));
        let more = argument(&page, "has_more") == true;
        assert_eq!(page.coverage[0].complete, !more);
        if !more {
            return pages;
        }
        let scan = argument(&page, "scan_seq").as_u64().expect("scan_seq");
        if let Some(before) = &before {
            assert!(scan < before.parse().expect("seq"), "each page goes back");
        }
        before = Some(scan.to_string());
        assert!(pages.len() < 200, "paging must end");
    }
}

/// `count` settled Operations, the fifth of them failed, oldest first.
fn settle(kernel: &mut Kernel, count: usize) -> Vec<OperationId> {
    (1..=count)
        .map(|i| {
            let fails = i == 5;
            let capability = if fails { "work.fail.v1" } else { "work.ok.v1" };
            submit_one(kernel, capability, &format!("op-{i}"), fails, now())
        })
        .collect()
}

#[test]
fn newest_first_reaches_every_operation_once_past_what_memory_keeps() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut kernel = open_kernel(&dir.path().join("store.db"), now());
    let mut expected = settle(&mut kernel, 1_500);
    assert!(kernel.settled_in_memory() <= 1_024, "some must be evicted");
    expected.reverse();
    let expected: Vec<String> = expected.iter().map(ToString::to_string).collect();

    let pages = walk_back(&kernel, &[("limit", "100")]);
    assert_eq!(pages[0], expected[..100], "the newest come first");
    assert_eq!(pages.concat(), expected);

    let failed = walk_back(&kernel, &[("states", "failed")]);
    assert_eq!(failed.concat(), [expected[1_495].clone()]);
}

#[test]
fn an_unsettled_operation_is_found_behind_a_long_journal_without_reading_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("store.db");
    let mut kernel = open_kernel(&path, now());
    let waiting = accept_one(&mut kernel, "work.ok.v1", "still-running", now());
    settle(&mut kernel, 1_200);

    // Hidden, the store cannot answer, so memory must.
    std::fs::rename(&path, dir.path().join("hidden.db")).expect("hide");
    let page = read(
        &kernel,
        &[
            ("order", "newest"),
            ("states", "accepted,running,waiting,completing"),
        ],
    )
    .expect("page");
    assert_eq!(ids(&page), [waiting.to_string()]);
    assert_eq!(argument(&page, "has_more"), false);
}

#[test]
fn a_page_cut_by_its_byte_budget_names_where_to_read_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut kernel = open_kernel(&dir.path().join("store.db"), now());
    let settled = settle(&mut kernel, 20);
    let page = kernel
        .view(
            ViewRequest {
                view: "operations".into(),
                arguments: BTreeMap::from([("order".into(), "newest".into())]),
                budget: Budget {
                    rows: None,
                    bytes: Some(2_048),
                },
                ..ViewRequest::default()
            },
            now(),
        )
        .expect("page");
    let kept = page.rows.len();
    assert!((1..20).contains(&kept), "the budget must cut, kept {kept}");
    let scan = argument(&page, "scan_seq").to_string();
    let next = read(
        &kernel,
        &[("order", "newest"), ("before_seq", &scan), ("limit", "1")],
    )
    .expect("next");
    assert_eq!(ids(&next), [settled[19 - kept].to_string()]);
}

/// Whatever the budget leaves of a page, it never claims there is nothing further back.
#[test]
fn a_page_with_little_or_no_room_says_there_is_more_and_moves_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut kernel = open_kernel(&dir.path().join("store.db"), now());
    let settled = settle(&mut kernel, 20);
    let read = |rows: Option<usize>, bytes: Option<usize>, offset: usize, limit: &str| {
        let mut arguments = BTreeMap::from([("order".to_owned(), "newest".to_owned())]);
        if !limit.is_empty() {
            arguments.insert("limit".into(), limit.into());
        }
        kernel
            .view(
                ViewRequest {
                    view: "operations".into(),
                    arguments,
                    budget: Budget { rows, bytes },
                    offset,
                    ..ViewRequest::default()
                },
                now(),
            )
            .expect("page")
    };
    for (page, shown, next) in [
        (read(Some(0), None, 0, ""), 1, 18),
        (read(None, Some(0), 0, ""), 1, 18),
        (read(None, None, 5, "5"), 0, 14),
    ] {
        assert_eq!(page.rows.len(), shown);
        assert_eq!(argument(&page, "has_more"), true);
        assert!(!page.coverage[0].complete);
        let scan = argument(&page, "scan_seq").to_string();
        let on = self::read(
            &kernel,
            &[("order", "newest"), ("before_seq", &scan), ("limit", "1")],
        )
        .expect("next");
        assert_eq!(ids(&on), [settled[next].to_string()]);
    }
}

#[test]
fn after_seq_ends_a_newest_first_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut kernel = open_kernel(&dir.path().join("store.db"), now());
    let settled = settle(&mut kernel, 10);
    let after = kernel
        .operation(settled[6])
        .expect("op")
        .last_seq
        .get()
        .to_string();
    let page = read(&kernel, &[("order", "newest"), ("after_seq", &after)]).expect("page");
    let expected: Vec<String> = settled[7..].iter().rev().map(ToString::to_string).collect();
    assert_eq!(ids(&page), expected);
    assert_eq!(argument(&page, "has_more"), false);
}

#[test]
fn a_bad_order_or_a_before_seq_read_forwards_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel = open_kernel(&dir.path().join("store.db"), now());
    for arguments in [
        &[("order", "sideways")][..],
        &[("before_seq", "9")][..],
        &[("order", "oldest"), ("before_seq", "9")][..],
        &[("order", "newest"), ("before_seq", "soon")][..],
    ] {
        let refusal = read(&kernel, arguments).expect_err("refused");
        assert_eq!(
            refusal.reason,
            reason::SW_ARGUMENTS_INVALID,
            "{arguments:?}"
        );
    }
}
