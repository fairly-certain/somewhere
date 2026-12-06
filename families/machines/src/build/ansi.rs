//! ANSI escape stripping for clean run output (re-exported from `sw_compute`).

pub(crate) use sw_compute::strip_ansi;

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
}
