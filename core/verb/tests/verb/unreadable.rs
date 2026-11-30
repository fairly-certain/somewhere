//! A refusal of unreadable arguments that holds no secret: serde's own message quotes what the
//! arguments held, and [`Unreadable::redacted`] keeps the kind of error and what was expected
//! and drops every value, for a secret sent in each wrong shape.
use serde::Deserialize;
use serde_json::{Value, json};
use sw_verb::Unreadable;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "only decoded")]
struct SetArguments {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    port: u32,
    #[serde(default)]
    kind: Option<Kind>,
    #[serde(default)]
    inner: Option<Inner>,
    #[serde(default)]
    names: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Aws,
    Gcloud,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(dead_code, reason = "only decoded")]
struct Inner {
    code: String,
}

fn unreadable(arguments: Value) -> Unreadable {
    match serde_json::from_value::<SetArguments>(arguments) {
        Ok(read) => panic!("read: {read:?}"),
        Err(e) => Unreadable(e),
    }
}

const SECRET: &str = "ghp_S3cr3tT0k3n";

#[test]
fn a_secret_in_each_wrong_shape_is_in_serdes_message_and_not_in_the_redacted_one() {
    let odd = format!("{SECRET}\"`, expected a string` \\");
    for (arguments, redacted) in [
        (
            json!({"enabled": SECRET}),
            "invalid type: string <redacted>, expected a boolean",
        ),
        (
            json!({"port": SECRET}),
            "invalid type: string <redacted>, expected u32",
        ),
        (
            json!({"kind": SECRET}),
            "unknown variant <redacted>, expected `aws` or `gcloud`",
        ),
        (
            json!({SECRET: true}),
            "unknown field <redacted>, expected one of `token`, `enabled`, `port`, `kind`, `inner`, `names`",
        ),
        (
            json!({"inner": SECRET}),
            "invalid type: string <redacted>, expected struct Inner",
        ),
        (
            json!({"inner": {"code": "x", SECRET: 1}}),
            "unknown field <redacted>, expected `code`",
        ),
        (
            json!({"names": [true, SECRET]}),
            "invalid type: boolean <redacted>, expected a string",
        ),
        (
            json!({"names": [SECRET, 7]}),
            "invalid type: integer <redacted>, expected a string",
        ),
        (
            json!({"enabled": odd}),
            "invalid type: string <redacted>, expected a boolean",
        ),
        (
            json!({odd.clone(): 1}),
            "unknown field <redacted>, expected one of `token`, `enabled`, `port`, `kind`, `inner`, `names`",
        ),
        (
            json!({"kind": odd}),
            "unknown variant <redacted>, expected `aws` or `gcloud`",
        ),
    ] {
        let e = unreadable(arguments.clone());
        assert_eq!(e.redacted(), redacted, "{arguments}");
        assert!(!e.redacted().contains("S3cr3t"), "{arguments}");
        // Display is serde's message, unchanged: a family whose golden rows pin it keeps it.
        assert_eq!(e.to_string(), e.0.to_string());
    }
    // serde's own message holds the secret where the arguments put it in a string or a name.
    assert!(
        unreadable(json!({"port": SECRET}))
            .to_string()
            .contains(SECRET)
    );
    assert!(unreadable(json!({SECRET: 1})).to_string().contains(SECRET));
}

#[test]
fn a_number_where_a_string_belongs_is_redacted_too() {
    let e = unreadable(json!({"token": 482_913}));
    assert_eq!(
        e.to_string(),
        "invalid type: integer `482913`, expected a string"
    );
    assert_eq!(
        e.redacted(),
        "invalid type: integer <redacted>, expected a string"
    );
    let e = unreadable(json!({"port": 99_999_999_999_u64}));
    assert_eq!(
        e.redacted(),
        "invalid value: integer <redacted>, expected u32"
    );
}

#[test]
fn an_error_with_no_value_is_kept_whole() {
    for arguments in [json!({"inner": {}}), json!(null), json!({"names": {}})] {
        let e = unreadable(arguments.clone());
        assert_eq!(e.redacted(), e.to_string(), "{arguments}");
    }
    assert_eq!(
        unreadable(json!({"inner": {}})).redacted(),
        "missing field `code`"
    );
    // A sequence decodes a struct by position: its first element is the token's value.
    assert_eq!(
        unreadable(json!([1, 2])).redacted(),
        "invalid type: integer <redacted>, expected a string"
    );
}

/// A token checked by a hand-written decoder whose error names the value.
#[derive(Debug)]
struct Token;

impl<'de> Deserialize<'de> for Token {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Err(serde::de::Error::custom(format!("token {s} is not valid")))
    }
}

/// A token whose decoder quotes the value after some text.
#[derive(Debug)]
struct Quoted;

impl<'de> Deserialize<'de> for Quoted {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Err(serde::de::Error::custom(format!("token a\"{s}\"")))
    }
}

/// A token whose decoder names the value as `Unexpected::Other`.
#[derive(Debug)]
struct Other;

impl<'de> Deserialize<'de> for Other {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Err(serde::de::Error::invalid_value(
            serde::de::Unexpected::Other(&s),
            &"a token",
        ))
    }
}

/// A token converted with `try_from`, whose error names the value.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
struct Converted;

impl TryFrom<String> for Converted {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        Err(format!("{s} is not a token"))
    }
}

fn unreadable_as<T: serde::de::DeserializeOwned + std::fmt::Debug>(arguments: Value) -> Unreadable {
    match serde_json::from_value::<T>(arguments) {
        Ok(read) => panic!("read: {read:?}"),
        Err(e) => Unreadable(e),
    }
}

#[test]
fn a_message_serde_did_not_word_is_withheld_whole() {
    const WITHHELD: &str = "the arguments do not read (data error; its text is withheld)";
    for e in [
        unreadable_as::<Token>(json!(SECRET)),
        unreadable_as::<Quoted>(json!(SECRET)),
        unreadable_as::<Other>(json!(SECRET)),
        unreadable_as::<Converted>(json!(SECRET)),
        unreadable_as::<jiff::Timestamp>(json!(SECRET)),
    ] {
        assert!(
            e.to_string().contains(SECRET) || e.to_string().contains('g'),
            "{e}"
        );
        assert_eq!(e.redacted(), WITHHELD, "{e}");
    }
    // jiff's own message shows the first character of what it could not parse.
    let jiff = unreadable_as::<jiff::Timestamp>(json!("Zulu"));
    assert!(jiff.to_string().contains('Z'), "{jiff}");
    assert_eq!(jiff.redacted(), WITHHELD);
}

#[test]
fn an_invalid_length_does_not_tell_how_many_elements_were_sent() {
    #[derive(Debug, Deserialize)]
    #[expect(dead_code, reason = "only decoded")]
    struct Pair(String, String);
    let e = unreadable_as::<Pair>(json!(["a"]));
    assert_eq!(
        e.to_string(),
        "invalid length 1, expected tuple struct Pair with 2 elements"
    );
    assert_eq!(
        e.redacted(),
        "invalid length <redacted>, expected tuple struct Pair with 2 elements"
    );
}
