//! [`crate::Unreadable::redacted`]: serde's message about arguments that do not read, with
//! every value the arguments held taken out. It fails closed: it rewrites only the shapes
//! serde words itself (`serde::de::Error`'s provided methods), and any other message, such
//! as a hand-written decoder's `Error::custom`, a `try_from` conversion's error, an
//! `Unexpected::Other` or another crate's parse error, is never printed at all.
//!
//! The shapes it rewrites, and where a value from the input stands in each:
//!
//! - `invalid type: <unexpected>, expected <expected>` and `invalid value: ...`, where the
//!   unexpected is one of serde's own kinds: one with no value (`map`, `sequence`, `null`), a
//!   kind and a backticked scalar (``integer `5` ``), or `string "..."`, written with `{:?}`
//!   so a quote inside it is escaped. The expectation comes from the input type;
//! - ``unknown field `<name>`, expected ...`` and ``unknown variant `<name>`, ...``, where the
//!   name is the input's and is written as it is, backticks included;
//! - `invalid length <n>, expected ...`, where the count is how many elements the input had;
//! - ``missing field `<name>` `` and ``duplicate field `<name>` ``, which name the type's
//!   field and hold nothing of the input.

const REDACTED: &str = "<redacted>";

/// serde's kinds of unexpected value that carry none of it, as `serde::de::Unexpected` and
/// serde_json write them.
const NO_VALUE: &[&str] = &[
    "null",
    "unit value",
    "Option value",
    "newtype struct",
    "sequence",
    "map",
    "enum",
    "unit variant",
    "newtype variant",
    "tuple variant",
    "struct variant",
    "byte array",
];

/// serde's kinds of unexpected value that write the value in backticks.
const SCALAR: &[&str] = &["boolean", "integer", "floating point", "character"];

const EXPECTED: &str = ", expected ";

/// `message` with every value from the input replaced by [`REDACTED`], or `None` when it is
/// not one of the shapes serde words itself.
pub(crate) fn message(message: &str) -> Option<String> {
    for prefix in ["invalid type: ", "invalid value: "] {
        if let Some(rest) = message.strip_prefix(prefix) {
            return unexpected(rest).map(|rest| format!("{prefix}{rest}"));
        }
    }
    for prefix in ["unknown field `", "unknown variant `"] {
        if let Some(rest) = message.strip_prefix(prefix) {
            let kind = prefix.trim_end_matches('`');
            return named(rest).map(|rest| format!("{kind}{REDACTED}{rest}"));
        }
    }
    if let Some(rest) = message.strip_prefix("invalid length ") {
        let (count, expected) = rest.split_once(EXPECTED)?;
        return count
            .chars()
            .all(|c| c.is_ascii_digit())
            .then(|| format!("invalid length {REDACTED}{EXPECTED}{expected}"));
    }
    for prefix in ["missing field `", "duplicate field `"] {
        if let Some(name) = message
            .strip_prefix(prefix)
            .and_then(|r| r.strip_suffix('`'))
            && !name.contains(['`', '"'])
        {
            return Some(message.to_owned());
        }
    }
    None
}

/// The rest of an `invalid type` or `invalid value` message: the unexpected value's kind
/// kept and its value redacted, then the expectation as it is.
fn unexpected(rest: &str) -> Option<String> {
    if let Some(string) = rest.strip_prefix("string \"") {
        let after = string.get(debug_end(string)?..)?;
        return after
            .starts_with(EXPECTED)
            .then(|| format!("string {REDACTED}{after}"));
    }
    if let Some((kind, value)) = rest.split_once(" `")
        && SCALAR.contains(&kind)
    {
        // A scalar's value never holds "`, expected ", and a character that is a backtick
        // ends at the first one, so the first is where the expectation begins.
        let end = value.find("`, expected ")?;
        return Some(format!("{kind} {REDACTED}{}", value.get(end + 1..)?));
    }
    let (kind, _) = rest.split_once(EXPECTED)?;
    NO_VALUE.contains(&kind).then(|| rest.to_owned())
}

/// The rest of an `unknown field` or `unknown variant` message after the name's opening
/// backtick: what follows the name, which is the type's own list. The name is written as it
/// is, so it may hold a backtick or either ending; the ending that comes last is the real
/// one, since the type's list holds neither.
fn named(rest: &str) -> Option<String> {
    let end = ["`, expected ", "`, there are no "]
        .iter()
        .filter_map(|ending| rest.rfind(ending))
        .max()?;
    rest.get(end + 1..).map(str::to_owned)
}

/// The byte offset just past the closing quote of a string written with `{:?}`, whose
/// opening quote is already consumed, or `None` when it does not close.
fn debug_end(text: &str) -> Option<usize> {
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        match (escaped, c) {
            (true, _) => escaped = false,
            (false, '\\') => escaped = true,
            (false, '"') => return Some(at + 1),
            (false, _) => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_shape_keeps_its_expectation_and_drops_its_value() {
        for (from, to) in [
            (
                r#"invalid type: string "ghp_s3cret", expected u32"#,
                "invalid type: string <redacted>, expected u32",
            ),
            (
                r#"invalid type: string "a\", expected b", expected a boolean"#,
                "invalid type: string <redacted>, expected a boolean",
            ),
            (
                "invalid type: integer `4242`, expected a string",
                "invalid type: integer <redacted>, expected a string",
            ),
            (
                "invalid type: character ```, expected a string",
                "invalid type: character <redacted>, expected a string",
            ),
            (
                "invalid type: map, expected a string",
                "invalid type: map, expected a string",
            ),
            (
                "unknown field `sk`live`, expected `pool` or `member`",
                "unknown field <redacted>, expected `pool` or `member`",
            ),
            (
                "unknown variant `tok`, expected one of `a`, `b`",
                "unknown variant <redacted>, expected one of `a`, `b`",
            ),
            (
                "unknown field `x`, there are no fields",
                "unknown field <redacted>, there are no fields",
            ),
            ("missing field `pool`", "missing field `pool`"),
            (
                "invalid length 1, expected struct BorrowArguments with 2 elements",
                "invalid length <redacted>, expected struct BorrowArguments with 2 elements",
            ),
        ] {
            assert_eq!(message(from).as_deref(), Some(to), "{from}");
        }
    }

    #[test]
    fn any_other_shape_is_not_recognised() {
        for from in [
            r#"the token "s3cret" is `wrong"#,
            r#"token a"s3cret""#,
            r#"invalid value: string "unterminated"#,
            "invalid value: s3cret, expected a token",
            "invalid type: s3cret `x`, expected a token",
            "invalid length many s3cret, expected 2",
            "missing field `pool` and s3cret",
            "unknown field `s3cret",
            "s3cret",
        ] {
            assert_eq!(message(from), None, "{from}");
        }
    }
}
