//! ANSI escape stripping and bounded tail-line helpers for clean command output.

/// Removes ANSI CSI (`\x1b[...<final>`) and OSC (`\x1b]...(\x07|\x1b\\)`) escape sequences
/// and normalises `\r\n` / bare `\r` progress overwrites so test/lint output is compact and
/// readable for agents without terminal-redraw noise.
pub(crate) fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                // CSI sequence: ESC [ <parameter/intermediate bytes> <final byte 0x40..=0x7e>
                i += 2;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                // OSC sequence: ESC ] ... BEL or ESC \
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            // Two-character ESC sequence: the escape and the one character after it, which
            // output that is not text may make a character of several bytes.
            i += 1;
            if let Some(ch) = input[i..].chars().next() {
                i += ch.len_utf8();
            }
            continue;
        }
        if bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                out.push('\n');
                i += 2;
                continue;
            }
            // Standalone CR overwrites the current line (progress spinners).
            if let Some(pos) = out.rfind('\n') {
                out.truncate(pos + 1);
            } else {
                out.clear();
            }
            i += 1;
            continue;
        }
        // Advance one UTF-8 char.
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Keeps at most the last `max_lines` lines of `input`, prepending a one-line omission notice
/// when earlier lines were dropped.
pub(crate) fn tail_lines(input: &str, max_lines: usize) -> String {
    if max_lines == 0 {
        return String::new();
    }
    let lines: Vec<&str> = input.lines().collect();
    if lines.len() <= max_lines {
        return input.to_owned();
    }
    let omitted = lines.len() - max_lines;
    let mut out = format!("... ({omitted} earlier lines omitted)\n");
    out.push_str(&lines[omitted..].join("\n"));
    if input.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Keeps lines matching any `|`-separated case-insensitive substring in `pattern`, plus up
/// to `context` neighbouring lines on each side, with 1-based line numbers and `--` between
/// disjoint hunks. Useful for pulling failures out of noisy test or build output without
/// flooding the caller's context window.
pub(crate) fn filter_lines(input: &str, pattern: &str, context: usize) -> String {
    if input.is_empty() {
        return String::new();
    }
    let terms: Vec<String> = pattern
        .split('|')
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty())
        .collect();
    if terms.is_empty() {
        return input.to_owned();
    }
    let lines: Vec<&str> = input.lines().collect();
    let total = lines.len();
    let mut matched = vec![false; total];
    let mut match_count = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        if terms.iter().any(|term| lower.contains(term)) {
            matched[idx] = true;
            match_count += 1;
        }
    }
    if match_count == 0 {
        return format!("... (0 of {total} lines matched grep {pattern:?})\n");
    }
    let mut keep = vec![false; total];
    for (idx, is_match) in matched.iter().enumerate() {
        if *is_match {
            let lo = idx.saturating_sub(context);
            let hi = idx.saturating_add(context).min(total - 1);
            for slot in &mut keep[lo..=hi] {
                *slot = true;
            }
        }
    }
    let kept_count = keep.iter().filter(|k| **k).count();
    let mut out = String::new();
    if kept_count < total {
        out.push_str(&format!(
            "... (grep {pattern:?}: {match_count} matches, {kept_count}/{total} lines kept)\n"
        ));
    }
    let mut prev_kept: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate() {
        if !keep[idx] {
            continue;
        }
        if let Some(prev) = prev_kept
            && idx > prev + 1
        {
            out.push_str("--\n");
        }
        out.push_str(&format!("{}: {line}\n", idx + 1));
        prev_kept = Some(idx);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_vitest_csi_and_carriage_return_redraws() {
        let raw = "\x1b[2K\x1b[1Gprogress 1/3\r\x1b[32m✓\x1b[39m all 3 tests passed\r\n";
        assert_eq!(strip_ansi(raw), "✓ all 3 tests passed\n");
    }

    #[test]
    fn an_escape_before_a_character_of_several_bytes_drops_both_and_never_panics() {
        assert_eq!(strip_ansi("a\x1b\u{e9}b"), "ab");
        assert_eq!(strip_ansi("\x1b\u{2713} done\n"), " done\n");
        // Bytes that are not text, as a run's output is decoded.
        let lossy = String::from_utf8_lossy(b"ok\x1b\xff\xfe tail");
        assert_eq!(strip_ansi(&lossy), "ok\u{fffd} tail");
        // An escape at the very end, and escapes whose sequences never end.
        assert_eq!(strip_ansi("end\x1b"), "end");
        assert_eq!(strip_ansi("x\x1b[31\u{e9}"), "x");
        assert_eq!(strip_ansi("x\x1b]8;;\u{e9}"), "x");
        assert_eq!(strip_ansi("\x1bMup"), "up");
    }

    #[test]
    fn strips_osc_hyperlinks() {
        let raw = "\x1b]8;;https://example.com\x07link\x1b]8;;\x1b\\ ok\n";
        assert_eq!(strip_ansi(raw), "link ok\n");
    }

    #[test]
    fn tails_lines_with_omission_header() {
        let text = "a\nb\nc\nd\ne\n";
        assert_eq!(tail_lines(text, 2), "... (3 earlier lines omitted)\nd\ne\n");
        assert_eq!(tail_lines(text, 10), text);
    }

    #[test]
    fn filters_lines_with_alternation_and_context() {
        let text =
            "ok 1\nnoise\nnot ok 2 - boom\ndetail line\nmore noise\nstill noise\nFAIL 3\nend\n";
        let filtered = filter_lines(text, "not ok|fail", 1);
        assert!(
            filtered.contains("2: noise\n3: not ok 2 - boom\n4: detail line\n"),
            "{filtered}"
        );
        assert!(
            filtered.contains("--\n6: still noise\n7: FAIL 3\n8: end\n"),
            "{filtered}"
        );
        assert!(!filtered.contains("1: ok 1"), "{filtered}");
        assert!(!filtered.contains("5: more noise"), "{filtered}");

        let none = filter_lines(text, "nonexistent", 2);
        assert_eq!(none, "... (0 of 8 lines matched grep \"nonexistent\")\n");
    }
}

#[cfg(test)]
mod proptests {
    use proptest::prelude::*;

    use super::{filter_lines, strip_ansi, tail_lines};

    fn arb_ansi_or_utf8() -> impl Strategy<Value = String> {
        let token = prop_oneof![
            Just("\x1b".to_owned()),
            Just("\x1b[".to_owned()),
            Just("\x1b[31m".to_owned()),
            Just("\x1b[2K\x1b[1G".to_owned()),
            Just("\x1b[38;5;".to_owned()),
            Just("\x1b]8;;https://example.com\x07".to_owned()),
            Just("\x1b]8;;\x1b\\".to_owned()),
            Just("\x1b]unterminated".to_owned()),
            Just("\r".to_owned()),
            Just("\r\n".to_owned()),
            Just("\n".to_owned()),
            Just("✓ é 日本語 🚀 ".to_owned()),
            ".{0,16}",
        ];
        proptest::collection::vec(token, 0..24).prop_map(|parts| parts.concat())
    }

    fn arb_lines_text() -> impl Strategy<Value = String> {
        let line = prop_oneof![
            Just("ok".to_owned()),
            Just("FAIL: boom".to_owned()),
            Just("warn: café 🚀".to_owned()),
            Just("ERROR: detail".to_owned()),
            Just("".to_owned()),
            "[^\n\r]{0,20}",
        ];
        let sep = prop_oneof![Just("\n"), Just("\r\n")];
        (
            proptest::collection::vec((line, sep), 0..30),
            prop_oneof![Just(None), Just(Some("last-no-eol".to_owned()))],
        )
            .prop_map(|(pairs, tail)| {
                let mut out = String::new();
                for (l, s) in pairs {
                    out.push_str(&l);
                    out.push_str(s);
                }
                if let Some(t) = tail {
                    out.push_str(&t);
                }
                out
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn strip_ansi_is_total_idempotent_and_removes_esc_and_cr(input in arb_ansi_or_utf8()) {
            let stripped = strip_ansi(&input);
            prop_assert!(!stripped.contains('\x1b'));
            prop_assert!(!stripped.contains('\r'));
            prop_assert_eq!(strip_ansi(&stripped), stripped);
        }

        #[test]
        fn tail_lines_preserves_trailing_newline_and_bounds_line_count(
            input in arb_lines_text(),
            max_lines in 0usize..=40,
        ) {
            let out = tail_lines(&input, max_lines);
            if max_lines == 0 {
                prop_assert!(out.is_empty());
            } else {
                let in_count = input.lines().count();
                if in_count <= max_lines {
                    prop_assert_eq!(out, input);
                } else {
                    prop_assert_eq!(out.ends_with('\n'), input.ends_with('\n'));
                    let out_lines: Vec<&str> = out.lines().collect();
                    // 1 omission header + max_lines kept lines.
                    prop_assert_eq!(out_lines.len(), max_lines + 1);
                    prop_assert!(out_lines[0].starts_with("... ("));
                    let expected_tail: Vec<&str> = input.lines().skip(in_count - max_lines).collect();
                    prop_assert_eq!(&out_lines[1..], expected_tail.as_slice());
                }
            }
        }

        #[test]
        fn filter_lines_emits_strictly_increasing_unique_line_numbers_and_never_panics(
            input in arb_lines_text(),
            pattern in prop_oneof![
                Just("fail|error".to_owned()),
                Just("warn|ok".to_owned()),
                Just("nonexistent".to_owned()),
                Just("|   |".to_owned()),
                ".{0,16}",
            ],
            context in prop_oneof![0usize..=10, Just(usize::MAX), Just(usize::MAX - 1)],
        ) {
            let out = filter_lines(&input, &pattern, context);
            let total = input.lines().count();
            if input.is_empty() {
                prop_assert!(out.is_empty());
            } else {
                let mut prev_num: Option<usize> = None;
                let mut saw_sep_after_prev = false;
                for line in out.lines() {
                    if line.starts_with("... (") {
                        continue;
                    }
                    if line == "--" {
                        saw_sep_after_prev = true;
                        continue;
                    }
                    if let Some((num_str, _)) = line.split_once(": ")
                        && let Ok(num) = num_str.parse::<usize>()
                    {
                        prop_assert!(num >= 1 && num <= total, "line {num} out of 1..={total}");
                        if let Some(prev) = prev_num {
                            prop_assert!(num > prev, "non-increasing or duplicate line number: {prev} then {num}");
                            if saw_sep_after_prev {
                                prop_assert!(num > prev + 1, "spurious '--' between adjacent lines {prev} and {num}");
                            } else {
                                prop_assert_eq!(num, prev + 1, "missing '--' between {} and {}", prev, num);
                            }
                        }
                        prev_num = Some(num);
                        saw_sep_after_prev = false;
                    }
                }
            }
        }
    }
}
