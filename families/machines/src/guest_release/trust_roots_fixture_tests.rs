use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;

use super::super::verify_signed_manifest;

const SHARED_FIXTURE_JSON: &str =
    include_str!("../../../../clients/cli/pkg/updater/testdata/trust_roots_fixtures.json");

#[derive(Deserialize)]
struct FixtureFile {
    schema_version: u32,
    cases: Vec<FixtureCase>,
}

#[derive(Deserialize)]
struct FixtureCase {
    name: String,
    now: String,
    trust_roots: Value,
    manifest: String,
    signature: String,
    expected: String,
}

#[test]
fn shared_trust_roots_fixtures_match_go_parity() {
    let fixture: FixtureFile =
        serde_json::from_str(SHARED_FIXTURE_JSON).expect("parse shared trust roots fixture JSON");
    assert_eq!(fixture.schema_version, 1);
    assert!(!fixture.cases.is_empty());

    for case in fixture.cases {
        let now: Timestamp = case
            .now
            .parse()
            .unwrap_or_else(|e| panic!("{}: invalid now timestamp {:?}: {e}", case.name, case.now));
        let result = verify_signed_manifest(
            &case.manifest,
            &case.signature,
            Some(&case.trust_roots),
            now,
        );
        match case.expected.as_str() {
            "allow" => {
                assert!(
                    result.is_ok(),
                    "{}: expected allow, got error: {:?}",
                    case.name,
                    result.err()
                );
            }
            "reject_revoked" => {
                let err = result.expect_err(&format!("{}: expected reject_revoked", case.name));
                assert!(
                    err.contains("revoked"),
                    "{}: expected revoked error, got: {err}",
                    case.name
                );
            }
            "reject_expired" => {
                let err = result.expect_err(&format!("{}: expected reject_expired", case.name));
                assert!(
                    err.contains("outside its validity window"),
                    "{}: expected expired/validity-window error, got: {err}",
                    case.name
                );
            }
            "reject_unknown" => {
                let err = result.expect_err(&format!("{}: expected reject_unknown", case.name));
                assert!(
                    err.contains("untrusted key"),
                    "{}: expected untrusted key error, got: {err}",
                    case.name
                );
            }
            "reject_invalid_config" => {
                let err =
                    result.expect_err(&format!("{}: expected reject_invalid_config", case.name));
                assert!(
                    err.contains("conflicting")
                        || err.contains("supported_algorithms")
                        || err.contains("unsupported algorithm")
                        || err.contains("revoked_fingerprints"),
                    "{}: expected invalid config error, got: {err}",
                    case.name
                );
            }
            other => panic!("{}: unknown expected outcome {other:?}", case.name),
        }
    }
}
