//! Core primitives for claims, claim types, and named walks (edges.md).

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_digest::{CanonicalError, Digest, Fold, Schema};
use sw_kernel_types::SchemaDoc;

/// Why a claim, claim type, or named walk is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClaimError {
    #[error("invalid subject {subject:?}: {reason}")]
    InvalidSubject { subject: String, reason: String },
    #[error("invalid reference {reference:?}: {reason}")]
    InvalidReference { reference: String, reason: String },
    #[error("invalid claim type {name:?}: {reason}")]
    InvalidType { name: String, reason: String },
    #[error("invalid named walk {name:?}: {reason}")]
    InvalidWalk { name: String, reason: String },
    #[error("claim type {name:?} is already registered with a different definition")]
    TypeConflict { name: String },
    #[error("named walk {name:?} is already registered with a different definition")]
    WalkConflict { name: String },
    #[error("unknown claim type {name:?}")]
    UnknownType { name: String },
    #[error("claim of type {claim_type:?} is invalid: {reason}")]
    InvalidClaim { claim_type: String, reason: String },
    #[error("canonical digest failed: {0}")]
    Canonical(#[from] CanonicalError),
}

/// Something Forge observes or owns: a resource ID, optionally followed by an opaque `/`-separated path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Subject(String);

impl Subject {
    /// Validates and constructs a subject.
    pub fn new(raw: impl Into<String>) -> Result<Self, ClaimError> {
        let s = raw.into();
        if s.is_empty() {
            return Err(ClaimError::InvalidSubject {
                subject: s,
                reason: "subject must not be empty".into(),
            });
        }
        if s.starts_with('/') || s.ends_with('/') || s.contains("//") {
            return Err(ClaimError::InvalidSubject {
                subject: s,
                reason: "subject path must not have empty, leading, or trailing segments".into(),
            });
        }
        if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ClaimError::InvalidSubject {
                subject: s,
                reason: "subject must not contain whitespace or control characters".into(),
            });
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The owning resource ID (the leading segment before the first `/`).
    pub fn resource(&self) -> &str {
        self.0.split('/').next().unwrap_or(&self.0)
    }

    /// The path below the owning resource, if any.
    pub fn path(&self) -> Option<&str> {
        self.0.split_once('/').map(|(_, rest)| rest)
    }

    /// Whether this subject is itself a top-level resource (no sub-path).
    pub fn is_resource(&self) -> bool {
        !self.0.contains('/')
    }
}

impl TryFrom<String> for Subject {
    type Error = ClaimError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Subject> for String {
    fn from(value: Subject) -> Self {
        value.0
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An object owned by an external source: `source` instance + source's own `id`, plus optional aliases.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub source: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

impl Reference {
    pub fn new(source: impl Into<String>, id: impl Into<String>) -> Result<Self, ClaimError> {
        let source = source.into();
        let id = id.into();
        let reference = Self {
            source,
            id,
            aliases: Vec::new(),
        };
        reference.validate()?;
        Ok(reference)
    }

    pub fn with_aliases(mut self, aliases: Vec<String>) -> Self {
        self.aliases = aliases;
        self
    }

    pub fn validate(&self) -> Result<(), ClaimError> {
        if self.source.is_empty()
            || self.source.contains(':')
            || self.source.chars().any(char::is_whitespace)
        {
            return Err(ClaimError::InvalidReference {
                reference: format!("{}:{}", self.source, self.id),
                reason: "source must be non-empty without ':' or whitespace".into(),
            });
        }
        if self.id.is_empty() || self.id.chars().any(char::is_control) {
            return Err(ClaimError::InvalidReference {
                reference: format!("{}:{}", self.source, self.id),
                reason: "id must be non-empty without control characters".into(),
            });
        }
        Ok(())
    }

    /// Canonical `source:id` identifier.
    pub fn canonical(&self) -> String {
        format!("{}:{}", self.source, self.id)
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.source, self.id)
    }
}

/// The target or value of a claim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClaimObject {
    Subject { subject: Subject },
    Reference(Reference),
    Value { value: Value },
}

impl ClaimObject {
    pub fn subject(subject: Subject) -> Self {
        Self::Subject { subject }
    }

    pub fn reference(reference: Reference) -> Self {
        Self::Reference(reference)
    }

    pub fn value(value: Value) -> Self {
        Self::Value { value }
    }
}

/// Who wrote a claim: an observer Operation (capability + pinned bundle) or a principal (decision 14).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Writer {
    Observer {
        capability: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle: Option<String>,
    },
    Principal {
        principal: String,
    },
}

impl Writer {
    pub fn observer(capability: impl Into<String>, bundle: Option<String>) -> Self {
        Self::Observer {
            capability: capability.into(),
            bundle,
        }
    }

    pub fn principal(principal: impl Into<String>) -> Self {
        Self::Principal {
            principal: principal.into(),
        }
    }

    pub fn is_observer(&self) -> bool {
        matches!(self, Self::Observer { .. })
    }

    pub fn is_principal(&self) -> bool {
        matches!(self, Self::Principal { .. })
    }

    /// Deterministic identifier for source scoping and keys.
    ///
    /// Observer claims key by `observer:<capability>` (without the transient bundle digest)
    /// because each capability belongs to at most one family or bundle (`SW_BUNDLE_COLLISION`),
    /// so rebuilding or repinning a bundle replaces its set in place rather than leaving stale
    /// per-digest copies (finding F206). The pinned bundle digest stays on [`Self::Observer`].
    pub fn stamp_id(&self) -> String {
        match self {
            Self::Observer { capability, .. } => format!("observer:{capability}"),
            Self::Principal { principal } => format!("principal:{principal}"),
        }
    }
}

/// Whether a subject holds one or many claims of a given type (decision 12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cardinality {
    One,
    Many,
}

/// How the generic walk treats a claim type (decision 17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The walk descends from subject to object subject.
    Structure,
    /// The walk attaches the claim to its subject's node.
    About,
}

/// What kind of object a claim type permits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObjectKind {
    /// Another Forge subject, optionally restricted to a subject kind.
    Subject {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subject_kind: Option<String>,
    },
    /// An external reference, optionally restricted to a source kind.
    Reference {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
    },
    /// A JSON value validated by a JSON Schema 2020-12 document.
    Value { schema: Value },
}

/// When a claim of a type becomes stale.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StaleRule {
    /// Never ages stale on time alone (e.g. a person's asserted intent).
    #[default]
    Never,
    /// Stale after `seconds` since `observed_at`.
    AfterSeconds { seconds: u64 },
    /// Stale when the owning resource's Generation advances past `resource_generation`.
    OnResourceGenerationChange,
    /// Stale when either `seconds` elapse or the owning resource's Generation advances.
    AfterSecondsOrGenerationChange { seconds: u64 },
}

impl StaleRule {
    /// Returns the stale duration in seconds if time-based staleness applies.
    pub fn stale_after_seconds(&self) -> Option<u64> {
        match self {
            Self::AfterSeconds { seconds } | Self::AfterSecondsOrGenerationChange { seconds } => {
                Some(*seconds)
            }
            Self::Never | Self::OnResourceGenerationChange => None,
        }
    }

    /// Whether a change in the owning resource's Generation marks the claim stale.
    pub fn checks_generation(&self) -> bool {
        matches!(
            self,
            Self::OnResourceGenerationChange | Self::AfterSecondsOrGenerationChange { .. }
        )
    }
}

/// Client display metadata driven by data in the claim type (decision 17).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayHint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

fn default_version() -> u32 {
    1
}

/// A registered claim (or condition) type schema (decisions 4, 16, 17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimType {
    pub name: String,
    #[serde(default = "default_version")]
    pub version: u32,
    pub subject_kind: String,
    pub object: ObjectKind,
    pub cardinality: Cardinality,
    pub role: Role,
    #[serde(default)]
    pub derived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corroborates: Option<String>,
    #[serde(default)]
    pub stale: StaleRule,
    #[serde(default)]
    pub display: DisplayHint,
    /// Optional JSON Schema for typed condition arguments (decision 16, track F).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments_schema: Option<Value>,
}

/// Validates a claim type name: lowercase alphanumeric, `_`, `-`, `.` separated segments.
pub(crate) fn valid_type_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.split('.').all(|seg| {
            !seg.is_empty()
                && seg.starts_with(|c: char| c.is_ascii_lowercase())
                && seg
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        })
}

impl ClaimType {
    /// Checks structural validity and compiles any embedded JSON Schemas.
    pub fn validate(&self) -> Result<(), ClaimError> {
        if !valid_type_name(&self.name) {
            return Err(ClaimError::InvalidType {
                name: self.name.clone(),
                reason: "name must be dot-separated lowercase identifiers".into(),
            });
        }
        if self.version == 0 {
            return Err(ClaimError::InvalidType {
                name: self.name.clone(),
                reason: "version must be >= 1".into(),
            });
        }
        if self.subject_kind.is_empty() || self.subject_kind.chars().any(char::is_whitespace) {
            return Err(ClaimError::InvalidType {
                name: self.name.clone(),
                reason: "subject_kind must be non-empty without whitespace".into(),
            });
        }
        if self.role == Role::Structure && !matches!(self.object, ObjectKind::Subject { .. }) {
            return Err(ClaimError::InvalidType {
                name: self.name.clone(),
                reason: "a structure claim type must target a subject object".into(),
            });
        }
        if self.derived
            && let Some(target) = &self.corroborates
            && !valid_type_name(target)
        {
            return Err(ClaimError::InvalidType {
                name: self.name.clone(),
                reason: format!("corroborates target {target:?} is not a valid type name"),
            });
        }
        if !self.derived && self.corroborates.is_some() {
            return Err(ClaimError::InvalidType {
                name: self.name.clone(),
                reason: "only a derived claim type may name corroborates".into(),
            });
        }
        if let ObjectKind::Value { schema } = &self.object {
            SchemaDoc::parse(&schema.to_string()).map_err(|e| ClaimError::InvalidType {
                name: self.name.clone(),
                reason: format!("value schema invalid: {e}"),
            })?;
        }
        if let Some(arg_schema) = &self.arguments_schema {
            SchemaDoc::parse(&arg_schema.to_string()).map_err(|e| ClaimError::InvalidType {
                name: self.name.clone(),
                reason: format!("arguments_schema invalid: {e}"),
            })?;
        }
        Ok(())
    }

    /// The RFC 8785 digest of this claim type definition.
    pub fn digest(&self) -> Result<Digest<Schema>, CanonicalError> {
        let text = serde_json::to_string(self).unwrap_or_default();
        sw_digest::digest::<Schema>(&text)
    }
}

fn default_depth() -> usize {
    3
}

fn default_true() -> bool {
    true
}

/// A named walk: walker parameters registered as data by a family or plugin (decision 7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedWalk {
    pub name: String,
    pub root_kind: String,
    #[serde(default)]
    pub reverse: bool,
    #[serde(default = "default_depth")]
    pub depth: usize,
    /// When empty, every registered non-derived type is included.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    #[serde(default = "default_true")]
    pub include_derived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    /// Deeper reads listed in the walk's `more` field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more: Vec<String>,
}

impl NamedWalk {
    pub fn validate(&self) -> Result<(), ClaimError> {
        if !valid_type_name(&self.name) {
            return Err(ClaimError::InvalidWalk {
                name: self.name.clone(),
                reason: "walk name must be lowercase identifier segments".into(),
            });
        }
        if self.root_kind.is_empty() {
            return Err(ClaimError::InvalidWalk {
                name: self.name.clone(),
                reason: "root_kind must be non-empty".into(),
            });
        }
        for ty in &self.types {
            if !valid_type_name(ty) {
                return Err(ClaimError::InvalidWalk {
                    name: self.name.clone(),
                    reason: format!("type filter entry {ty:?} is not a valid type name"),
                });
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<Digest<Fold>, CanonicalError> {
        let text = serde_json::to_string(self).unwrap_or_default();
        sw_digest::digest::<Fold>(&text)
    }
}
