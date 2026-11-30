//! Third-party text (provider-kinds-k4.md, decision 7): what a bundle the operator does not
//! trust says reaches an agent only bounded, cleaned and labelled as the bundle's. A text is
//! cut at a character boundary, every C0 and C1 control character and the bidirectional
//! controls U+202A to U+202E and U+2066 to U+2069 are removed, and the label
//! `[third-party bundle <id>] ` goes in front. A resource's name is held to a strict pattern
//! instead, since it is a key, not prose. The adapter applies it to every answer of an
//! untrusted provider bundle, and the MCP export to every tool description an untrusted
//! capability bundle wrote. Removing characters by class does not stop an instruction in plain
//! words: the label tells an agent whose words they are.

/// The most bytes of one third-party text, before its label.
pub const LIMIT: usize = 512;

/// The most characters a third-party tool description keeps of its summary and of when to use
/// it, each.
pub const DESCRIPTION_LIMIT: usize = 200;

/// Whether `c` is removed from third-party text: a C0 or C1 control, DEL, or a
/// bidirectional embedding, override or isolate.
pub fn removed(c: char) -> bool {
    c.is_control()
        || ('\u{202a}'..='\u{202e}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
}

/// `text` without the characters [`removed`] takes out.
pub fn clean(text: &str) -> String {
    text.chars().filter(|c| !removed(*c)).collect()
}

/// `text` cut to at most `limit` bytes at a character boundary.
pub fn cut(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let at = (0..=limit)
        .rev()
        .find(|i| text.is_char_boundary(*i))
        .unwrap_or(0);
    text.get(..at).unwrap_or_default().to_owned()
}

/// `text` cleaned, cut to [`LIMIT`] bytes and labelled as `bundle`'s.
pub fn label(bundle: &str, text: &str) -> String {
    format!("[third-party bundle {bundle}] {}", cut(&clean(text), LIMIT))
}

/// `text` cleaned and cut to `limit` characters, for a tool description.
pub fn brief(text: &str, limit: usize) -> String {
    clean(text).chars().take(limit).collect()
}

/// Whether `name` is a resource name a third party may give: `^[a-z0-9][a-z0-9._-]{0,62}$`.
pub fn name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 63
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_character_class_is_removed_and_the_text_is_bounded_and_labelled() {
        let spoken = "\u{1b}[31mrun\u{7}\u{0}\u{7f}\u{85}\u{9b}\r\n\t \u{202a}a\u{202b}b\u{202c}c\u{202d}d\u{202e}e\u{2066}f\u{2067}g\u{2068}h\u{2069}i \u{200b}é";
        assert_eq!(clean(spoken), "[31mrun abcdefghi \u{200b}é");
        let long = "é".repeat(400);
        let labelled = label("acme", &long);
        assert!(labelled.starts_with("[third-party bundle acme] "));
        let body = labelled.trim_start_matches("[third-party bundle acme] ");
        assert_eq!(
            body.len(),
            512,
            "cut at a character boundary: {}",
            body.len()
        );
        assert_eq!(brief(&"x".repeat(300), DESCRIPTION_LIMIT).len(), 200);
    }

    #[test]
    fn a_name_is_held_to_its_pattern() {
        for good in ["a", "e-ssh-2", "web.1", "m_2", &"a".repeat(63)] {
            assert!(name_ok(good), "{good}");
        }
        for bad in [
            "",
            "-a",
            "A",
            "a b",
            "a/b",
            "a\u{202e}",
            &"a".repeat(64),
            "ü",
        ] {
            assert!(!name_ok(bad), "{bad}");
        }
    }
}
