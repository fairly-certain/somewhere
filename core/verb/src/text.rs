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

/// Stream data is hydrated by the kernel before a composite resumes. A partial
/// preview is useful in a failure report, but must never become input to a parser.
#[derive(Debug, thiserror::Error)]
pub enum StreamError<'a> {
    #[error("could not hydrate {member} from {artifact} ({omitted} bytes omitted)")]
    Retained {
        member: &'a str,
        artifact: &'a str,
        omitted: u64,
        tail: &'a str,
    },
    #[error("invalid exec stream {0}")]
    Invalid(&'a str),
}

/// Read an exec child stream. Successful empty streams may be omitted.
pub fn exec_stream<'a>(
    output: &'a serde_json::Map<String, serde_json::Value>,
    member: &'a str,
) -> Result<&'a str, StreamError<'a>> {
    use serde_json::Value;
    match output.get(member) {
        None | Some(Value::Null) => Ok(""),
        Some(Value::String(text)) => Ok(text),
        Some(Value::Object(stub)) => {
            if let Some(artifact) = stub.get("artifact").and_then(Value::as_str)
                && !artifact.is_empty()
                && let Some(omitted) = stub.get("omitted_bytes").and_then(Value::as_u64)
                && stub
                    .get("selector")
                    .and_then(Value::as_str)
                    .and_then(|s| s.strip_prefix('/'))
                    == Some(member)
            {
                Err(StreamError::Retained {
                    member,
                    artifact,
                    omitted,
                    tail: stub.get("tail").and_then(Value::as_str).unwrap_or_default(),
                })
            } else {
                Err(StreamError::Invalid(member))
            }
        }
        Some(_) => Err(StreamError::Invalid(member)),
    }
}

/// A bounded diagnostic for a command that has already failed. Preserve the reference
/// even if the spill's tail is empty or longer than the message budget.
pub fn exec_diagnostic(
    output: &serde_json::Map<String, serde_json::Value>,
    member: &str,
) -> Option<String> {
    let (text, detail) = match exec_stream(output, member) {
        Ok(text) => (text.trim(), None),
        Err(error @ StreamError::Retained { tail, .. }) => (tail.trim(), Some(error.to_string())),
        Err(error) => return Some(error.to_string()),
    };
    if text.is_empty() {
        return detail;
    }
    let start = text.ceil_char_boundary(text.len().saturating_sub(512));
    let mut message = if start == 0 {
        text.to_owned()
    } else {
        format!("...{}", text.get(start..).unwrap_or_default().trim_start())
    };
    if let Some(note) = detail {
        message.push_str(" [");
        message.push_str(&note);
        message.push(']');
    }
    Some(message)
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
