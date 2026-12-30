//! UTF-8 char-boundary-safe text clipping and truncation helpers.

/// Clips `s` to at most `max_bytes` UTF-8 bytes without splitting a character or adding an
/// ellipsis.
pub fn clip_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default().to_owned()
}

/// Truncates `s` to at most `max_bytes` UTF-8 bytes without splitting a character, appending
/// `'…'` when truncated and `max_bytes` can fit the ellipsis.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    const ELLIPSIS: &str = "…";
    let ellipsis_bytes = ELLIPSIS.len();
    if max_bytes < ellipsis_bytes {
        return clip_utf8(s, max_bytes);
    }
    let mut out = clip_utf8(s, max_bytes - ellipsis_bytes);
    out.push_str(ELLIPSIS);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clip_utf8_respects_char_boundaries() {
        assert_eq!(clip_utf8("", 5), "");
        assert_eq!(clip_utf8("hello", 5), "hello");
        assert_eq!(clip_utf8("hello", 3), "hel");
        assert_eq!(clip_utf8("hello", 0), "");

        let emoji = "a🦀b🚀";
        assert_eq!(clip_utf8(emoji, 1), "a");
        assert_eq!(clip_utf8(emoji, 4), "a");
        assert_eq!(clip_utf8(emoji, 5), "a🦀");
        assert_eq!(clip_utf8(emoji, 6), "a🦀b");
        assert_eq!(clip_utf8(emoji, 9), "a🦀b");
        assert_eq!(clip_utf8(emoji, 10), "a🦀b🚀");

        let cjk = "日本語テスト";
        assert_eq!(clip_utf8(cjk, 2), "");
        assert_eq!(clip_utf8(cjk, 3), "日");
        assert_eq!(clip_utf8(cjk, 5), "日");
        assert_eq!(clip_utf8(cjk, 6), "日本");
        assert!(clip_utf8(cjk, 7).len() <= 7);
    }

    #[test]
    fn truncate_utf8_adds_ellipsis_within_byte_budget() {
        assert_eq!(truncate_utf8("hello", 5), "hello");
        assert_eq!(truncate_utf8("hello world", 8), "hello…");
        assert_eq!(truncate_utf8("hello", 2), "he");
        assert_eq!(truncate_utf8("hello", 0), "");

        let emoji = "🦀🚀🎉";
        let t = truncate_utf8(emoji, 7);
        assert_eq!(t, "🦀…");
        assert!(t.len() <= 7);

        let cjk = "日本語テスト";
        let t = truncate_utf8(cjk, 9);
        assert_eq!(t, "日本…");
        assert!(t.len() <= 9);
        assert_eq!(truncate_utf8(cjk, 10), "日本…");
    }
}
