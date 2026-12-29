use crate::markdown::{
    MAX_SLUG, bare_pipe, join_row, rewrite_links, slug, split_row, to_entry, to_index,
};

#[test]
fn split_row_keeps_escaped_pipes_and_code_spans() {
    let cases: &[(&str, Option<&[&str]>, bool)] = &[
        ("| a | b |", Some(&["a", "b"]), true),
        (
            "| `$(ls -d \"x\"/*/ \\| tail -n 1)` | b |",
            Some(&["`$(ls -d \"x\"/*/ \\| tail -n 1)`", "b"]),
            true,
        ),
        ("| a \\| b | c |", Some(&["a \\| b", "c"]), true),
        (
            "| `fleet wake|sleep` and `rules add|remove` | c |",
            Some(&["`fleet wake|sleep` and `rules add|remove`", "c"]),
            true,
        ),
        ("| ``a`|`b`` | c |", Some(&["``a`|`b``", "c"]), true),
        ("| an `unclosed | c |", Some(&["an `unclosed", "c"]), true),
        ("| a |  | c |", Some(&["a", "", "c"]), true),
        ("| a |b |", None, false),
        ("| a  | b |", Some(&["a ", "b"]), true),
        ("not a row", None, false),
    ];
    for &(line, want_cells, want_ok) in cases {
        let (cells, ok) = split_row(line);
        assert_eq!(ok, want_ok, "line={line:?}");
        if let Some(wc) = want_cells {
            let got: Vec<&str> = cells.iter().map(String::as_str).collect();
            assert_eq!(got.as_slice(), wc, "line={line:?}");
        }
        if ok {
            assert_eq!(join_row(&cells), line);
        }
    }

    for (text, want) in [
        ("a \\| b", false),
        ("`a|b`", false),
        ("`a \\| b`", false),
        ("a | b", true),
        ("`a` | b", true),
        ("plain", false),
    ] {
        assert_eq!(bare_pipe(text), want, "text={text:?}");
    }
}

#[test]
fn links_move_one_folder_down_and_back() {
    let cases = [
        (
            "[a](delivery.md#milestones)",
            "[a](../delivery.md#milestones)",
        ),
        (
            "[a](../../../reviews/x.md#5-recs), [b](evidence/p7.md)",
            "[a](../../../../reviews/x.md#5-recs), [b](../evidence/p7.md)",
        ),
        ("![chart](charts/a.svg)", "![chart](../charts/a.svg)"),
        (
            "[a](https://example.com/x.md) [m](mailto:a@b.c) [h](#here) [r][label]",
            "[a](https://example.com/x.md) [m](mailto:a@b.c) [h](#here) [r][label]",
        ),
        (
            "`[a](delivery.md)` and [b](a_(b).md)",
            "`[a](delivery.md)` and [b](../a_(b).md)",
        ),
        (
            "[t](x.md \"title\") [e]() [<a>](<y z.md>)",
            "[t](../x.md \"title\") [e]() [<a>](<y z.md>)",
        ),
        (
            "[label]: evidence/x.md\n[abs]: https://example.com",
            "[label]: ../evidence/x.md\n[abs]: https://example.com",
        ),
    ];
    for (index, entry) in cases {
        assert_eq!(rewrite_links(index, to_entry), entry, "to_entry {index:?}");
        assert_eq!(
            rewrite_links(entry, |d| to_index("findings", d)),
            index,
            "to_index {entry:?}"
        );
    }
    assert_eq!(
        rewrite_links("[F12](F12.md#state)", |d| to_index("findings", d)),
        "[F12](findings/F12.md#state)"
    );
}

#[test]
fn slug_matches_go_rules() {
    let cases = [
        ("Durability (M6)", 0, "durability-m6"),
        (
            "Open items from cut and partly cut slices",
            0,
            "open-items-from-cut-and-partly-cut-slices",
        ),
        (
            "The kill gate's event log, made sound",
            MAX_SLUG,
            "the-kill-gates-event-log-made-sound",
        ),
        (
            "The Firecracker gates at once, a first narrow live run",
            MAX_SLUG,
            "the-firecracker-gates-at-once-a-first",
        ),
        (
            "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz",
            MAX_SLUG,
            "abcdefghijklmnopqrstuvwxyzabcdefghijklmn",
        ),
        ("—", MAX_SLUG, "entry"),
        ("9", MAX_SLUG, "9"),
    ];
    for (text, limit, want) in cases {
        assert_eq!(slug(text, limit), want, "text={text:?} limit={limit}");
    }
}
