//! Golden N-1 / N / N+1 wire compatibility tests (Stage 2) against `contract/compat/index.json`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

fn compat_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/compat")
}

#[derive(Debug, Deserialize)]
struct CompatIndex {
    schema_version: u32,
    current_contract_version: u32,
    fixtures: Vec<CompatEntry>,
}

#[derive(Debug, Deserialize)]
struct CompatEntry {
    file: String,
    tier: String,
    schema: String,
    target: String,
    #[serde(default)]
    expect_warnings: Option<bool>,
    #[serde(default)]
    expect_error_reason: Option<String>,
    description: String,
}

fn read_index() -> Result<CompatIndex> {
    let path = compat_dir().join("index.json");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn decode_collect_ignored<T: DeserializeOwned>(value: Value) -> Result<(T, Vec<String>)> {
    let mut ignored = Vec::new();
    let decoded: T = serde_ignored::deserialize(value, |path| ignored.push(path.to_string()))
        .context("decoding generated contract type")?;
    ignored.sort();
    ignored.dedup();
    Ok((decoded, ignored))
}

#[test]
fn compat_index_covers_every_fixture_file() -> Result<()> {
    let index = read_index()?;
    ensure!(index.schema_version == 1, "expected schema_version 1");
    ensure!(
        index.current_contract_version == sw_contract::CONTRACT_VERSION,
        "index current_contract_version {} != CONTRACT_VERSION {}",
        index.current_contract_version,
        sw_contract::CONTRACT_VERSION
    );
    ensure!(!index.fixtures.is_empty(), "compat index has no fixtures");

    let mut listed = BTreeSet::new();
    for entry in &index.fixtures {
        ensure!(
            matches!(entry.tier.as_str(), "n_minus_1" | "n" | "n_plus_1"),
            "unexpected tier {:?} in {}",
            entry.tier,
            entry.file
        );
        ensure!(
            !entry.target.trim().is_empty(),
            "empty target for {}",
            entry.file
        );
        ensure!(
            !entry.description.trim().is_empty(),
            "empty description for {}",
            entry.file
        );
        ensure!(
            listed.insert(entry.file.clone()),
            "duplicate fixture entry {}",
            entry.file
        );
        ensure!(
            compat_dir().join(&entry.file).is_file(),
            "missing fixture file {}",
            entry.file
        );
    }

    for item in std::fs::read_dir(compat_dir())? {
        let name = item?.file_name().to_string_lossy().into_owned();
        if name == "index.json" {
            continue;
        }
        ensure!(
            listed.contains(&name),
            "unindexed fixture file in contract/compat/: {name}"
        );
    }
    Ok(())
}

#[test]
fn all_golden_compat_fixtures_decode_into_contract_types() -> Result<()> {
    let index = read_index()?;
    for entry in &index.fixtures {
        let path = compat_dir().join(&entry.file);
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let raw: Value =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;

        match entry.schema.as_str() {
            "View" => {
                let view: sw_contract::View = serde_json::from_value(raw)
                    .with_context(|| format!("{} as View", entry.file))?;
                ensure!(
                    *view.contract_version == i64::from(sw_contract::CONTRACT_VERSION),
                    "{}: contract_version mismatch",
                    entry.file
                );
                if entry.file == "v10-view-daemon-ahead.json" {
                    let api = view.rows[0]
                        .get("current")
                        .and_then(|c| c.get("api"))
                        .context("v10-view-daemon-ahead missing current.api")?;
                    ensure!(api.get("min").and_then(Value::as_i64) == Some(9));
                    ensure!(api.get("max").and_then(Value::as_i64) == Some(10));
                }
            }
            "Operation" => {
                let op: sw_contract::Operation = serde_json::from_value(raw)
                    .with_context(|| format!("{} as Operation", entry.file))?;
                ensure!(
                    *op.contract_version == i64::from(sw_contract::CONTRACT_VERSION),
                    "{}: contract_version mismatch",
                    entry.file
                );
            }
            "ErrorResponse" => {
                let err: sw_contract::ErrorResponse = serde_json::from_value(raw)
                    .with_context(|| format!("{} as ErrorResponse", entry.file))?;
                ensure!(
                    *err.contract_version == i64::from(sw_contract::CONTRACT_VERSION),
                    "{}: contract_version mismatch",
                    entry.file
                );
            }
            "Health" => {
                let health: sw_contract::Health = serde_json::from_value(raw)
                    .with_context(|| format!("{} as Health", entry.file))?;
                ensure!(health.ok, "{}: expected ok health fixture", entry.file);
            }
            "BundleManifest" => {
                let (manifest, ignored) =
                    decode_collect_ignored::<sw_contract::BundleManifest>(raw)
                        .with_context(|| format!("{} as BundleManifest", entry.file))?;
                if entry.expect_warnings == Some(true) {
                    ensure!(
                        !ignored.is_empty(),
                        "{} expected ignored unknown fields, got none",
                        entry.file
                    );
                } else {
                    ensure!(
                        ignored.is_empty(),
                        "{} had unexpected ignored fields: {ignored:?}",
                        entry.file
                    );
                }
                if entry.expect_error_reason.as_deref() == Some("SW_MANIFEST_FEATURE_UNSUPPORTED") {
                    ensure!(
                        !manifest.required_host_features.is_empty(),
                        "{} should declare required_host_features",
                        entry.file
                    );
                }
            }
            other => bail!("unsupported schema {other:?} in {}", entry.file),
        }
    }
    Ok(())
}

#[test]
fn peer_claim_v2_n_minus_1_and_n_plus_1_compat() -> Result<()> {
    // N-1: legacy PeerClaim omitting node_role, release, protocols, contexts, bundles, update_status.
    let n_minus_1 = serde_json::json!({
        "daemon": "dmn_00000000000000000000000001",
        "epoch": 1,
        "build": "v0.42.0",
        "api": { "min": 8, "max": 8 },
        "endpoints": ["https://host-a.example.ts.net:7443/"]
    });
    let (legacy, ignored) = decode_collect_ignored::<sw_contract::PeerClaim>(n_minus_1)?;
    ensure!(ignored.is_empty(), "n-1 PeerClaim ignored: {ignored:?}");
    ensure!(legacy.node_role.is_none());
    ensure!(legacy.release.is_none());
    ensure!(legacy.protocols.is_none());
    ensure!(legacy.contexts.is_empty());
    ensure!(legacy.bundles.is_empty());
    ensure!(legacy.update_status.is_none());

    // N: full PeerClaim v2 sample.
    let sample_text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/samples/peer-claim-v2.json"),
    )?;
    let n: Value = serde_json::from_str(&sample_text)?;
    let (v2, ignored_v2) = decode_collect_ignored::<sw_contract::PeerClaim>(n.clone())?;
    ensure!(
        ignored_v2.is_empty(),
        "v2 PeerClaim ignored: {ignored_v2:?}"
    );
    ensure!(v2.node_role == Some(sw_contract::NodeRole::Server));
    ensure!(v2.contexts == vec!["default", "cloud"]);
    ensure!(v2.bundles.len() == 1);

    // N+1: PeerClaim v2 with unknown future fields decodes without error.
    let mut n_plus_1 = n;
    n_plus_1["future_region"] = Value::String("eu-west-1".into());
    n_plus_1["release"]["future_sig_alg"] = Value::String("ssh-ed25519".into());
    let (ahead, ignored_ahead) = decode_collect_ignored::<sw_contract::PeerClaim>(n_plus_1)?;
    ensure!(
        !ignored_ahead.is_empty(),
        "expected N+1 extra fields to be recorded as ignored"
    );
    ensure!(ahead.node_role == Some(sw_contract::NodeRole::Server));
    Ok(())
}

#[test]
fn n_plus_1_unknown_members_are_recorded() -> Result<()> {
    let index = read_index()?;
    let mut checked = 0usize;
    for entry in index.fixtures.iter().filter(|e| e.tier == "n_plus_1") {
        // Feature-gate rejection fixtures test required_host_features rather than unknown fields.
        if entry.expect_error_reason.as_deref() == Some("SW_MANIFEST_FEATURE_UNSUPPORTED") {
            continue;
        }
        let path = compat_dir().join(&entry.file);
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let raw: Value =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        let (ignored, captured_extra) = match entry.schema.as_str() {
            "View" => {
                let (view, ignored) = decode_collect_ignored::<sw_contract::View>(raw)?;
                (ignored, !view.extra.is_empty())
            }
            "Operation" => (
                decode_collect_ignored::<sw_contract::Operation>(raw)?.1,
                false,
            ),
            "ErrorResponse" => (
                decode_collect_ignored::<sw_contract::ErrorResponse>(raw)?.1,
                false,
            ),
            "Health" => (decode_collect_ignored::<sw_contract::Health>(raw)?.1, false),
            "BundleManifest" => (
                decode_collect_ignored::<sw_contract::BundleManifest>(raw)?.1,
                false,
            ),
            other => bail!("unsupported schema {other:?} in {}", entry.file),
        };
        ensure!(
            !ignored.is_empty() || captured_extra,
            "n_plus_1 fixture {} recorded zero unknown members (ignored={ignored:?}, extra={captured_extra})",
            entry.file
        );
        checked += 1;
    }
    ensure!(checked > 0, "no n_plus_1 fixtures checked");
    Ok(())
}
