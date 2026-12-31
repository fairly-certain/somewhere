//! Full schema validation at admission (capabilities.md, "Registration and discovery": the
//! dynamic envelope carries validated JSON, schemas cannot fetch remote references, and
//! validation has size, depth and time limits; the contract's `SchemaDocument.limits`).
//!
//! A schema is validated synchronously when it is parsed, as a JSON Schema 2020-12 document
//! with `jsonschema`, and the compiled validator is retained for later checks. Every
//! reference outside the document is refused while it compiles, so a registered schema never
//! fetches anything: a `$ref` to a URL fails the registration, and one into the document's
//! own `$defs` resolves as written. A document over [`MAX_BYTES`] or nested deeper than
//! [`MAX_DEPTH`] is refused before it compiles. Formats are annotations only, as 2020-12
//! says. The validator is compiled once, at parse time, and stored inside a [`OnceLock`] for
//! [`SchemaDoc::check`].
//!
//! The readings picked where the design is open:
//!
//! - The limits are Go's: 64 KiB and a depth of 16 levels of JSON nesting.
//! - The time limit is the document's shape, not a clock: the kernel never reads a clock,
//!   and a document within the size and depth limits, with no pattern compiled from an
//!   argument, validates in bounded time. `max_validate_ms` stays a hypothesis.
//! - A refusal names the first error by its place in the arguments, `/expect_status`, or
//!   `the arguments` at the top.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use serde_json::Value;
use sw_digest::{Digest, Schema};

use crate::registry::RegistryError;

/// A JSON Schema document and its digest, the schema Generation an Operation pins.
/// Internally `Arc`-shared so cloning is O(1); compiled synchronously at parse time and
/// reused by every [`SchemaDoc::check`] ([`crate::schema`]).
#[derive(Debug, Clone)]
pub struct SchemaDoc {
    inner: Arc<SchemaDocInner>,
}

#[derive(Debug)]
struct SchemaDocInner {
    value: Value,
    text_len: usize,
    digest: Digest<Schema>,
    compiled: OnceLock<Compiled>,
}

/// Two schema documents are the same Generation when their digests are.
impl PartialEq for SchemaDoc {
    fn eq(&self, other: &Self) -> bool {
        self.inner.digest == other.inner.digest
    }
}

impl Eq for SchemaDoc {}

impl SchemaDoc {
    /// A schema from its JSON text. It must be an object with a canonical form that compiles
    /// as JSON Schema 2020-12 within the size and depth limits, with no reference outside
    /// itself. The compiled validator is kept and reused by every [`SchemaDoc::check`].
    pub fn parse(text: &str) -> Result<SchemaDoc, RegistryError> {
        if let Some(doc) = schema_cache()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(text)
        {
            return Ok(doc);
        }
        let doc = compile(text)?;
        schema_cache()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(text, doc.clone());
        Ok(doc)
    }

    pub fn digest(&self) -> Digest<Schema> {
        self.inner.digest
    }

    pub fn value(&self) -> &Value {
        &self.inner.value
    }

    /// Checks `arguments` against the whole schema; the reason names the first problem and
    /// where it is.
    pub fn check(&self, arguments: &Value) -> Result<(), String> {
        let compiled = match self.inner.compiled.get() {
            Some(compiled) => compiled,
            None => {
                let built = Compiled::compile(&self.inner.value, self.inner.text_len)
                    .map_err(|e| e.to_string())?;
                self.inner.compiled.get_or_init(|| built)
            }
        };
        compiled.check(arguments)
    }
}

/// Parses and compiles `text` into a [`SchemaDoc`] without consulting a cache. The caller
/// decides whether to retain it.
fn compile(text: &str) -> Result<SchemaDoc, RegistryError> {
    let value: Value =
        serde_json::from_str(text).map_err(|e| RegistryError::Schema(e.to_string()))?;
    let text_len = text.len();
    let compiled =
        Compiled::compile(&value, text_len).map_err(|e| RegistryError::Schema(e.to_string()))?;
    let digest =
        sw_digest::digest::<Schema>(text).map_err(|e| RegistryError::Schema(e.to_string()))?;
    Ok(SchemaDoc {
        inner: Arc::new(SchemaDocInner {
            value,
            text_len,
            digest,
            compiled: OnceLock::from(compiled),
        }),
    })
}

/// The most parsed schema documents retained in the process-wide cache.
const MAX_CACHED_SCHEMAS: usize = 512;

/// The parsed-schema cache: schema text to the `SchemaDoc` compiled from it, capped at
/// [`MAX_CACHED_SCHEMAS`] entries. The production cache and the bounded-cache test both use
/// these exact `get`/`insert` methods, so the test proves the shipped bound.
#[derive(Debug, Default)]
struct SchemaCache {
    entries: HashMap<String, SchemaDoc>,
}

impl SchemaCache {
    fn get(&self, text: &str) -> Option<SchemaDoc> {
        self.entries.get(text).cloned()
    }

    /// Retains `doc` while the cache is under its bound; a full cache stops inserting, so the
    /// entries already in it keep their compiled validators.
    fn insert(&mut self, text: &str, doc: SchemaDoc) {
        if self.entries.len() < MAX_CACHED_SCHEMAS {
            self.entries.insert(text.to_owned(), doc);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

fn schema_cache() -> &'static Mutex<SchemaCache> {
    static CACHE: OnceLock<Mutex<SchemaCache>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// The largest schema document the kernel compiles, in bytes of its text.
pub const MAX_BYTES: usize = 64 << 10;

/// The deepest JSON nesting a schema document may have.
pub const MAX_DEPTH: usize = 16;

/// Why a schema document is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    #[error("a schema document is {0} bytes, over the {MAX_BYTES}-byte limit")]
    TooLarge(usize),
    #[error("a schema document nests {0} levels, past the limit of {MAX_DEPTH}")]
    TooDeep(usize),
    #[error("a schema is a JSON object")]
    NotObject,
    #[error("the schema does not compile: {0}")]
    Invalid(String),
}

/// A schema compiled for validation.
#[derive(Clone)]
pub(crate) struct Compiled(Arc<jsonschema::Validator>);

impl fmt::Debug for Compiled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Compiled")
    }
}

/// The retriever every compilation uses: it fetches nothing.
#[derive(Debug)]
struct Refuse;

#[derive(Debug)]
struct Refused(String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} is outside the document; a schema never fetches",
            self.0
        )
    }
}

impl std::error::Error for Refused {}

impl jsonschema::Retrieve for Refuse {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err(Box::new(Refused(uri.as_str().to_owned())))
    }
}

/// The deepest nesting of `value`: a scalar is 0, an empty object or array 1.
fn depth(value: &Value) -> usize {
    match value {
        Value::Object(members) => 1 + members.values().map(depth).max().unwrap_or(0),
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => 0,
    }
}

impl Compiled {
    /// Compiles `value`, whose text is `bytes` long, within the limits.
    pub(crate) fn compile(value: &Value, bytes: usize) -> Result<Compiled, SchemaError> {
        if bytes > MAX_BYTES {
            return Err(SchemaError::TooLarge(bytes));
        }
        if !value.is_object() {
            return Err(SchemaError::NotObject);
        }
        let levels = depth(value);
        if levels > MAX_DEPTH {
            return Err(SchemaError::TooDeep(levels));
        }
        jsonschema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .with_retriever(Refuse)
            .build(value)
            .map(|v| Compiled(Arc::new(v)))
            .map_err(|e| SchemaError::Invalid(e.to_string()))
    }

    /// Checks `instance`; the reason names the first error and where it is.
    pub(crate) fn check(&self, instance: &Value) -> Result<(), String> {
        match self.0.iter_errors(instance).next() {
            None => Ok(()),
            Some(error) => {
                let at = error.instance_path().to_string();
                let place = if at.is_empty() {
                    "the arguments".to_owned()
                } else {
                    at
                };
                Err(match bound(error.kind(), error.instance()) {
                    Some(measured) => format!("{place}: {measured}"),
                    None => format!("{place}: {error}"),
                })
            }
        }
    }
}

/// A size bound the value broke, as its measure beside the bound, or `None` for any other
/// error. The validator's own message quotes the whole value, which for a long string
/// costs a reader its length again and never says by how much it is over.
fn bound(kind: &jsonschema::error::ValidationErrorKind, value: &Value) -> Option<String> {
    use jsonschema::error::ValidationErrorKind as Kind;
    let (measure, unit) = match value {
        Value::String(text) => (text.chars().count() as u64, "characters"),
        Value::Array(items) => (items.len() as u64, "items"),
        Value::Object(members) => (members.len() as u64, "members"),
        Value::Null | Value::Bool(_) | Value::Number(_) => return None,
    };
    let (limit, over) = match kind {
        Kind::MaxLength { limit } | Kind::MaxItems { limit } | Kind::MaxProperties { limit } => {
            (*limit, true)
        }
        Kind::MinLength { limit } | Kind::MinItems { limit } | Kind::MinProperties { limit } => {
            (*limit, false)
        }
        Kind::AdditionalItems { .. }
        | Kind::AdditionalProperties { .. }
        | Kind::AnyOf { .. }
        | Kind::BacktrackLimitExceeded { .. }
        | Kind::RegexEngineFailure { .. }
        | Kind::Constant { .. }
        | Kind::Contains
        | Kind::ContentEncoding { .. }
        | Kind::ContentMediaType { .. }
        | Kind::Custom { .. }
        | Kind::Enum { .. }
        | Kind::ExclusiveMaximum { .. }
        | Kind::ExclusiveMinimum { .. }
        | Kind::FalseSchema
        | Kind::Format { .. }
        | Kind::FromUtf8 { .. }
        | Kind::Maximum { .. }
        | Kind::Minimum { .. }
        | Kind::MultipleOf { .. }
        | Kind::Not { .. }
        | Kind::OneOfMultipleValid { .. }
        | Kind::OneOfNotValid { .. }
        | Kind::Pattern { .. }
        | Kind::PropertyNames { .. }
        | Kind::Required { .. }
        | Kind::Type { .. }
        | Kind::UnevaluatedItems { .. }
        | Kind::UnevaluatedProperties { .. }
        | Kind::UniqueItems
        | Kind::Referencing(_) => return None,
    };
    Some(if over {
        format!(
            "{measure} {unit}, over the limit of {limit} by {}",
            measure.saturating_sub(limit)
        )
    } else {
        format!(
            "{measure} {unit}, under the minimum of {limit} by {}",
            limit.saturating_sub(measure)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn compiled(schema: &Value) -> Result<Compiled, SchemaError> {
        Compiled::compile(schema, schema.to_string().len())
    }

    /// Parses through an isolated cache, so this test never fills the process-wide one and
    /// cannot poison another test that expects a cache hit.
    fn parse_in(cache: &mut SchemaCache, text: &str) -> Result<SchemaDoc, RegistryError> {
        if let Some(doc) = cache.get(text) {
            return Ok(doc);
        }
        let doc = compile(text)?;
        cache.insert(text, doc.clone());
        Ok(doc)
    }

    fn cache_schema(i: usize) -> String {
        format!(r#"{{"title":"s{i}","type":"object","properties":{{"k":{{"type":"string"}}}}}}"#)
    }

    /// The cache is strictly bounded: it keeps the entries already in it when full, a repeated
    /// lookup returns the exact same `Arc`, and an entry the full cache refuses still parses
    /// into a working validator.
    #[test]
    fn the_schema_cache_is_bounded_and_returns_valid_validators() {
        let mut cache = SchemaCache::default();
        let mut cached = Vec::new();
        for i in 0..MAX_CACHED_SCHEMAS {
            let text = cache_schema(i);
            let doc = parse_in(&mut cache, &text).unwrap();
            assert!(doc.check(&json!({"k": "ok"})).is_ok());
            cached.push(doc);
        }
        assert_eq!(
            cache.len(),
            MAX_CACHED_SCHEMAS,
            "the cache must hold exactly {MAX_CACHED_SCHEMAS} entries"
        );
        let first_again = parse_in(&mut cache, &cache_schema(0)).unwrap();
        assert!(
            Arc::ptr_eq(&cached[0].inner, &first_again.inner),
            "a repeated lookup of a cached schema must return the same Arc"
        );

        for i in MAX_CACHED_SCHEMAS..MAX_CACHED_SCHEMAS + 32 {
            let text = cache_schema(i);
            let doc = parse_in(&mut cache, &text).unwrap();
            assert!(
                doc.check(&json!({"k": "ok"})).is_ok(),
                "overflow schema {i} must still accept a matching instance"
            );
            assert!(
                doc.check(&json!({"k": 1})).is_err(),
                "overflow schema {i} must still reject a non-matching instance"
            );
            let again = parse_in(&mut cache, &text).unwrap();
            assert!(
                !Arc::ptr_eq(&doc.inner, &again.inner),
                "overflow schema {i} must not be cached"
            );
        }
        assert_eq!(
            cache.len(),
            MAX_CACHED_SCHEMAS,
            "the cache must stay at {MAX_CACHED_SCHEMAS} entries after overflow parses"
        );
        let still_cached = parse_in(&mut cache, &cache_schema(0)).unwrap();
        assert!(
            Arc::ptr_eq(&cached[0].inner, &still_cached.inner),
            "an entry inserted before the overflow must stay cached"
        );
    }

    #[test]
    fn validation_reaches_below_the_top_level() {
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object", "required": ["url"], "additionalProperties": false,
            "properties": {
                "url": {"type": "string", "enum": ["http://status.test/"]},
                "expect_status": {"type": "integer", "minimum": 100, "maximum": 599},
                "body": {"type": "object", "properties": {"head": {"type": "string"}}, "required": ["head"]}
            }
        });
        let s = compiled(&schema).unwrap();
        assert!(s.check(&json!({"url": "http://status.test/"})).is_ok());
        let enumerated = s.check(&json!({"url": "http://elsewhere/"})).unwrap_err();
        assert!(enumerated.starts_with("/url: "), "{enumerated}");
        let bounded = s
            .check(&json!({"url": "http://status.test/", "expect_status": 42}))
            .unwrap_err();
        assert!(bounded.starts_with("/expect_status: "), "{bounded}");
        let nested = s
            .check(&json!({"url": "http://status.test/", "body": {}}))
            .unwrap_err();
        assert!(nested.starts_with("/body: "), "{nested}");
        let top = s.check(&json!({})).unwrap_err();
        assert!(top.starts_with("the arguments: "), "{top}");
    }

    /// Interface finding 4 of 2026-11-08: a refusal of a size bound names the measured size
    /// beside the bound and never quotes the value back.
    #[test]
    fn a_broken_size_bound_names_the_measure_against_the_bound() {
        let schema = json!({
            "type": "object",
            "properties": {
                "text": {"type": "string", "minLength": 1, "maxLength": 2048},
                "fields": {"type": "array", "maxItems": 2}
            }
        });
        let s = compiled(&schema).unwrap();
        let long = s.check(&json!({"text": "x".repeat(2926)})).unwrap_err();
        assert_eq!(
            long,
            "/text: 2926 characters, over the limit of 2048 by 878"
        );
        let short = s.check(&json!({"text": ""})).unwrap_err();
        assert_eq!(short, "/text: 0 characters, under the minimum of 1 by 1");
        let many = s.check(&json!({"fields": [1, 2, 3]})).unwrap_err();
        assert_eq!(many, "/fields: 3 items, over the limit of 2 by 1");
    }

    #[test]
    fn a_reference_outside_the_document_is_refused_and_a_local_one_resolves() {
        let remote = json!({"$ref": "https://example.test/schema.json"});
        assert!(matches!(compiled(&remote), Err(SchemaError::Invalid(_))));
        let local = json!({
            "$defs": {"name": {"type": "string"}},
            "type": "object", "properties": {"name": {"$ref": "#/$defs/name"}}
        });
        let s = compiled(&local).unwrap();
        assert!(s.check(&json!({"name": 1})).is_err());
        assert!(s.check(&json!({"name": "a"})).is_ok());
    }

    #[test]
    fn size_and_depth_are_limited() {
        let mut deep = json!({"type": "string"});
        for _ in 0..MAX_DEPTH {
            deep = json!({"type": "object", "properties": {"a": deep}});
        }
        assert!(matches!(compiled(&deep), Err(SchemaError::TooDeep(_))));
        let wide = json!({"type": "object", "description": "x".repeat(MAX_BYTES)});
        assert!(matches!(compiled(&wide), Err(SchemaError::TooLarge(_))));
        assert_eq!(compiled(&json!([])).err(), Some(SchemaError::NotObject));
    }

    #[test]
    fn schema_doc_validates_synchronously_shares_arc_and_keeps_the_compiled_validator() {
        // Parse-time rejection matches Compiled::compile rules synchronously.
        assert!(SchemaDoc::parse("not-json").is_err());
        assert!(SchemaDoc::parse("[]").is_err());
        assert!(SchemaDoc::parse(r#"{"$ref":"https://example.test/schema.json"}"#).is_err());
        let mut deep = json!({"type": "string"});
        for _ in 0..MAX_DEPTH {
            deep = json!({"type": "object", "properties": {"a": deep}});
        }
        assert!(SchemaDoc::parse(&deep.to_string()).is_err());
        let wide = json!({"type": "object", "description": "x".repeat(MAX_BYTES)});
        assert!(SchemaDoc::parse(&wide.to_string()).is_err());

        let text = r#"{"type":"object","required":["name"],"properties":{"name":{"type":"string","minLength":1}}}"#;
        let doc = SchemaDoc::parse(text).unwrap();
        let clone = doc.clone();
        assert!(
            Arc::ptr_eq(&doc.inner, &clone.inner),
            "clone must share Arc"
        );
        assert_eq!(doc, clone);
        let parsed = doc
            .inner
            .compiled
            .get()
            .expect("parse must retain the compiled validator");
        let parsed_ptr = Arc::as_ptr(&parsed.0);

        assert!(doc.check(&json!({"name": "alice"})).is_ok());
        let first = doc
            .inner
            .compiled
            .get()
            .expect("validator stays cached after check");
        assert_eq!(
            parsed_ptr,
            Arc::as_ptr(&first.0),
            "check must reuse the validator compiled at parse"
        );

        let err = clone.check(&json!({"name": ""})).unwrap_err();
        assert_eq!(err, "/name: 0 characters, under the minimum of 1 by 1");
        let second = clone.inner.compiled.get().expect("validator stays cached");
        assert_eq!(parsed_ptr, Arc::as_ptr(&second.0));
        assert!(
            doc.check(&json!({}))
                .unwrap_err()
                .starts_with("the arguments: ")
        );
    }

    #[test]
    fn schema_doc_parse_compiles_once_and_check_validates_without_recompiling() {
        let text = r#"{"type":"object","required":["count"],"properties":{"count":{"type":"integer","minimum":1}}}"#;
        let doc = SchemaDoc::parse(text).unwrap();
        let compiled = doc
            .inner
            .compiled
            .get()
            .expect("parse must compile and store the validator");
        let before = Arc::as_ptr(&compiled.0);
        assert!(doc.check(&json!({"count": 3})).is_ok());
        assert!(doc.check(&json!({"count": 0})).is_err());
        let after = doc.inner.compiled.get().expect("validator stays stored");
        assert_eq!(
            before,
            Arc::as_ptr(&after.0),
            "check must not compile a second validator"
        );
    }

    #[test]
    fn repeated_parse_of_the_same_text_shares_the_cached_arc() {
        let text = r#"{"type":"object","properties":{"cached_probe":{"type":"string"}}}"#;
        let first = SchemaDoc::parse(text).expect("first parse");
        let second = SchemaDoc::parse(text).expect("second parse");
        assert!(
            Arc::ptr_eq(&first.inner, &second.inner),
            "repeated parse of identical schema text must reuse the cached SchemaDoc Arc"
        );
    }
}
