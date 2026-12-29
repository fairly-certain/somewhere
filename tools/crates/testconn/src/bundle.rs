//! Test connector manifest, schemas, and canonical bundle digest helpers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_digest::{Bundle as BundleKind, Digest, Schema as SchemaKind};

use crate::TestConnError;

/// Raw bytes of `tools/cmd/sw-testconn/manifest.json` embedded at compile time.
pub const EMBEDDED_MANIFEST: &[u8] = include_bytes!("../../../cmd/sw-testconn/manifest.json");

/// Bundle name, version, and permitted destination.
pub const BUNDLE: &str = "forge-test-connector";
/// Bundle version.
pub const VERSION: &str = "0.4.0";
/// Publisher identifier.
pub const PUBLISHER: &str = "forge";
/// Host protocol version spoken by this connector.
pub const HOST_PROTOCOL: i32 = 1;
/// Platform marker.
pub const ANY_PLATFORM: &str = "any";
/// Host kind.
pub const HOST_SUBPROCESS: &str = "subprocess";
/// Concurrency policy.
pub const CONCURRENCY_NONE: &str = "none";
/// Repeatable read effect class.
pub const EFFECT_REPEATABLE_READ: &str = "repeatable_read";
/// When-busy policy.
pub const WHEN_BUSY_REJECT: &str = "reject";
/// Secret path value meaning no secret is requested.
pub const SECRET_NONE: &str = "none";
/// Single permitted destination URL in the built-in manifest.
pub const PERMITTED: &str = "http://status.internal.example.com/";
/// Timeout (seconds) for the confirmed probe capability.
pub const CONFIRM_TIMEOUT: i32 = 600;
/// Expiry (seconds) for the human confirmation ask.
pub const ASK_EXPIRY: i32 = 300;
/// Connector executable name.
pub const EXECUTABLE: &str = "forge-testconn";
/// Maximum inline result bytes before spilling to an artifact.
pub const MAX_RESULT: i32 = 4096;
/// Suffix identifying the confirmed-probe capability inside any manifest.
pub(crate) const CONFIRM_SUFFIX: &str = ".confirm.v1";

/// Protocol version range advertised in `manifest.json` and `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolRange {
    /// Minimum supported host protocol version.
    pub min: i32,
    /// Maximum supported host protocol version.
    pub max: i32,
}

/// Optional requirement on another capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    /// Required capability identifier.
    pub capability: String,
}

/// Lease specification declared by a provided capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseSpec {
    /// Lease name.
    pub name: String,
    /// Lease scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// Presentation hint for a provided capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presentation {
    /// Optional renderer name.
    pub renderer: Option<String>,
    /// Form kind (`"schema"`).
    pub form: String,
}

/// Selection guidance for a provided capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    /// When callers should pick this capability.
    pub use_when: String,
    /// When callers should avoid this capability.
    pub avoid_when: String,
}

/// Prerequisite statement for a provided capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prerequisite {
    /// Short prerequisite name.
    pub name: String,
    /// Whether the prerequisite currently holds.
    pub holds: bool,
    /// Supporting explanation.
    pub detail: String,
}

/// Example call and result pair embedded in a manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Example {
    /// Example input arguments.
    pub arguments: Value,
    /// Example output result.
    pub result: Value,
}

/// Optional concurrency limits on a bundle manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Maximum concurrent in-flight invocations.
    pub in_flight: i32,
}

/// One capability provided by the bundle manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provided {
    /// Capability identifier.
    pub capability: String,
    /// One-line summary.
    pub summary: String,
    /// Input JSON Schema digest.
    pub schema_in: String,
    /// Output JSON Schema digest.
    pub schema_out: String,
    /// Error JSON Schema digest.
    pub error_schema: String,
    /// Maximum result bytes before spilling.
    pub max_result_bytes: i32,
    /// Effect class.
    pub effect: String,
    /// Busy handling policy.
    pub when_busy: String,
    /// Supported cancellation phases.
    pub cancellation: Vec<String>,
    /// Concurrency mode.
    pub concurrency: String,
    /// Execution timeout in seconds.
    pub timeout_seconds: i32,
    /// Declared leases.
    pub leases: Vec<LeaseSpec>,
    /// Permitted caller kinds.
    pub callers: Vec<String>,
    /// UI presentation hints.
    pub presentation: Presentation,
    /// Agent selection guidance.
    pub selection: Selection,
    /// Human-readable prerequisites.
    pub prerequisites: Vec<Prerequisite>,
    /// Example invocations.
    pub examples: Vec<Example>,
}

/// Bundle manifest read by `swd` and embedded into `sw-testconn`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Bundle name.
    pub bundle: String,
    /// Semantic bundle version.
    pub version: String,
    /// Publisher name.
    pub publisher: String,
    /// Supported host protocol versions.
    pub host_protocol: ProtocolRange,
    /// Supported platforms.
    pub platforms: Vec<String>,
    /// Host transport kind.
    pub host: String,
    /// Capabilities provided by this bundle.
    pub provides: Vec<Provided>,
    /// Required external capabilities.
    pub requires: Vec<Requirement>,
    /// Optional external capabilities.
    pub optional: Vec<Requirement>,
    /// Configuration schema digest.
    pub configuration: String,
    /// Requested permissions.
    pub permissions: Vec<String>,
    /// Permitted network destinations.
    pub network: Vec<String>,
    /// Requested secrets (must remain empty for credential-free bundles).
    pub secrets: Vec<String>,
    /// Requested devices.
    pub devices: Vec<String>,
    /// Optional runtime limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
}

impl Manifest {
    /// Returns the provided capability metadata if present in this manifest.
    pub fn capability(&self, id: &str) -> Option<&Provided> {
        self.provides.iter().find(|p| p.capability == id)
    }

    /// Computes the canonical RFC 8785 bundle digest of this manifest.
    pub fn digest(&self) -> Result<Digest<BundleKind>, TestConnError> {
        let text = serde_json::to_string(self)
            .map_err(|e| TestConnError::Message(format!("encode manifest: {e}")))?;
        manifest_digest(&text)
    }
}

/// Computes the canonical RFC 8785 bundle digest of raw `manifest.json` text.
pub fn manifest_digest(text: &str) -> Result<Digest<BundleKind>, TestConnError> {
    sw_digest::digest::<BundleKind>(text)
        .map_err(|e| TestConnError::Message(format!("canonical manifest digest: {e}")))
}

/// Decodes the embedded `tools/cmd/sw-testconn/manifest.json` and returns both the
/// parsed [`Manifest`] and its canonical digest computed directly from the embedded bytes.
pub fn embedded_manifest() -> Result<(Manifest, Digest<BundleKind>), TestConnError> {
    let text = std::str::from_utf8(EMBEDDED_MANIFEST)
        .map_err(|e| TestConnError::Message(format!("built-in manifest is not UTF-8: {e}")))?;
    let manifest: Manifest = serde_json::from_str(text).map_err(|e| {
        TestConnError::Message(format!("its built-in manifest does not decode: {e}"))
    })?;
    let digest = manifest_digest(text)?;
    Ok((manifest, digest))
}

/// Options controlling [`generated_manifest`] for tests and schema checks.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Extra required capability IDs.
    pub requires: Vec<String>,
    /// Secret names (used by isolation proofs).
    pub secrets: Option<Vec<String>>,
    /// Override timeout in seconds for both capabilities when non-zero.
    pub timeout_seconds: i32,
    /// Optional in-flight concurrency limit.
    pub in_flight: i32,
}

fn schema_entry(value: &Value) -> Result<(Digest<SchemaKind>, Value), TestConnError> {
    let text = serde_json::to_string(value)
        .map_err(|e| TestConnError::Message(format!("encode schema: {e}")))?;
    let digest = sw_digest::digest::<SchemaKind>(&text)
        .map_err(|e| TestConnError::Message(format!("digest schema: {e}")))?;
    Ok((digest, value.clone()))
}

fn object_schema(required: Vec<&str>, properties: Value) -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties,
    })
}

/// Returns the contract error JSON Schema document and its canonical digest.
pub fn error_schema() -> Result<(Digest<SchemaKind>, Value), TestConnError> {
    schema_entry(&json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:error",
        "type": "object",
        "required": ["code", "reason", "message"],
        "properties": {
            "code": { "type": "string" },
            "reason": { "type": "string" },
            "message": { "type": "string" },
            "hint": { "type": "string" },
            "actions": { "type": "array" },
        }
    }))
}

/// Generates the connector manifest and its schema map, matching Go `testconn.Manifest`.
pub fn generated_manifest(
    options: &Options,
) -> Result<(Manifest, BTreeMap<String, Value>), TestConnError> {
    let (mut manifest, _) = embedded_manifest()?;
    let mut schemas = BTreeMap::new();

    let (err_digest, err_doc) = error_schema()?;
    schemas.insert(err_digest.to_string(), err_doc);

    let (in_digest, in_doc) = schema_entry(&object_schema(
        vec!["url"],
        json!({
            "url": {
                "type": "string",
                "title": "URL",
                "enum": [PERMITTED],
                "description": "One of the bundle's permitted destinations.",
            },
            "expect_status": {
                "type": "integer",
                "title": "Expected status",
                "minimum": 100,
                "maximum": 599,
                "default": 200,
            },
            "instance": {
                "type": "string",
                "title": "Instance",
            },
        }),
    ))?;
    schemas.insert(in_digest.to_string(), in_doc);

    let (out_digest, out_doc) = schema_entry(&object_schema(
        vec!["status", "matched", "elapsed_ms", "body"],
        json!({
            "status": { "type": "integer", "title": "Status" },
            "matched": { "type": "boolean", "title": "Matched" },
            "elapsed_ms": { "type": "integer", "title": "Elapsed (ms)" },
            "body": {
                "type": "object",
                "title": "Body",
                "required": ["head", "omitted_bytes"],
                "additionalProperties": false,
                "properties": {
                    "head": { "type": "string" },
                    "tail": { "type": "string" },
                    "omitted_bytes": { "type": "integer", "minimum": 0 },
                    "artifact": { "type": "string" },
                },
            },
        }),
    ))?;
    schemas.insert(out_digest.to_string(), out_doc);

    let (cfg_digest, cfg_doc) = schema_entry(&object_schema(vec![], json!({})))?;
    schemas.insert(cfg_digest.to_string(), cfg_doc);

    manifest.configuration = cfg_digest.to_string();
    let (probe_timeout, confirm_timeout) = if options.timeout_seconds == 0 {
        (10, CONFIRM_TIMEOUT)
    } else {
        (options.timeout_seconds, options.timeout_seconds)
    };
    for provided in &mut manifest.provides {
        provided.schema_in = in_digest.to_string();
        provided.schema_out = out_digest.to_string();
        provided.error_schema = err_digest.to_string();
        provided.timeout_seconds = if provided.capability.ends_with(CONFIRM_SUFFIX) {
            confirm_timeout
        } else {
            probe_timeout
        };
    }
    manifest.requires = options
        .requires
        .iter()
        .cloned()
        .map(|capability| Requirement { capability })
        .collect();
    if let Some(secrets) = &options.secrets {
        manifest.secrets.clone_from(secrets);
    }
    manifest.limits = (options.in_flight > 0).then_some(Limits {
        in_flight: options.in_flight,
    });
    Ok((manifest, schemas))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_manifest_matches_schemas_json_and_digest() {
        let (manifest, digest) = embedded_manifest().expect("embedded manifest");
        let (generated, schemas) = generated_manifest(&Options::default()).expect("generated");
        assert_eq!(manifest, generated);
        assert_eq!(
            manifest.digest().expect("struct digest"),
            digest,
            "canonical digest of re-encoded Manifest must equal embedded manifest.json digest"
        );
        assert_eq!(manifest.bundle, BUNDLE);
        assert_eq!(manifest.version, VERSION);
        assert_eq!(manifest.publisher, PUBLISHER);
        assert_eq!(manifest.host_protocol.min, 1);
        assert_eq!(manifest.host_protocol.max, HOST_PROTOCOL);
        assert_eq!(manifest.provides.len(), 2);

        let expected_schemas_raw = include_str!("../../../cmd/sw-testconn/schemas.json");
        let expected_schemas: BTreeMap<String, Value> =
            serde_json::from_str(expected_schemas_raw).expect("schemas.json");
        assert_eq!(schemas, expected_schemas);
    }

    #[test]
    fn manifest_options_override_fields() {
        let opts = Options {
            requires: vec!["facts.observe.v1".to_owned()],
            secrets: Some(vec!["TOKEN".to_owned()]),
            timeout_seconds: 30,
            in_flight: 4,
        };
        let (manifest, _) = generated_manifest(&opts).expect("generated with options");
        assert_eq!(manifest.requires.len(), 1);
        assert_eq!(manifest.secrets, vec!["TOKEN"]);
        assert_eq!(manifest.limits, Some(Limits { in_flight: 4 }));
        assert!(manifest.provides.iter().all(|p| p.timeout_seconds == 30));
    }
}
