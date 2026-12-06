//! ANSI escape stripping for clean command/build output.
//!
//! Shared in `sw-compute` so sibling domain families (`sw-family-machines`,
//! `sw-family-workspace`, etc.) can strip terminal control sequences without depending
//! on each other (`boundary.toml` Rule 5).

/// Removes ANSI CSI (`\x1b[...<final>`) and OSC (`\x1b]...(\x07|\x1b\\)`) escape sequences
/// and normalises `\r\n` / bare `\r` progress overwrites so test/build output is compact and
/// readable for agents without terminal-redraw noise.
pub fn strip_ansi(input: &str) -> String {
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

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
    fn strips_osc_hyperlinks_and_preserves_multiline_cr_overwrites() {
        let raw = "\x1b]8;;https://example.com\x07link\x1b]8;;\x1b\\ ok\n";
        assert_eq!(strip_ansi(raw), "link ok\n");

        let progress = "line 1\nstep 10%\rstep 50%\rstep 100%\r\nline 3";
        assert_eq!(strip_ansi(progress), "line 1\nstep 100%\nline 3");
    }

    fn ansi_fragment() -> impl Strategy<Value = String> {
        prop_oneof![
            any::<String>(),
            Just("\x1b".to_owned()),
            Just("\x1b[".to_owned()),
            Just("\x1b[31m".to_owned()),
            Just("\x1b[2K\x1b[1G".to_owned()),
            Just("\x1b[31\u{e9}".to_owned()),
            Just("\x1b]8;;https://example.com\x07".to_owned()),
            Just("\x1b]8;;\x1b\\".to_owned()),
            Just("\x1b]8;;\u{2603}".to_owned()),
            Just("\x1b\u{1f600}".to_owned()),
            Just("\r".to_owned()),
            Just("\r\n".to_owned()),
            Just("\n".to_owned()),
        ]
    }

    proptest! {
        #[test]
        fn never_panics_removes_esc_and_cr_and_is_idempotent(
            parts in prop::collection::vec(ansi_fragment(), 0..24)
        ) {
            let input: String = parts.concat();
            let stripped = strip_ansi(&input);
            prop_assert!(!stripped.contains('\x1b'));
            prop_assert!(!stripped.contains('\r'));
            prop_assert_eq!(strip_ansi(&stripped), stripped);
        }

        #[test]
        fn plain_text_without_esc_or_cr_is_unchanged(
            input in "[^\x1b\r]{0,128}"
        ) {
            prop_assert_eq!(strip_ansi(&input), input);
        }
    }
}
