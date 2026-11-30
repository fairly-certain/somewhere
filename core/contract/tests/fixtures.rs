//! The strict decode (rust-workspace.md, "The gates"): every JSON fixture in
//! `docs/proposals/forge/core-platform/fixtures` and every `contract/samples/*.json` decodes
//! into its generated type, and a member the type ignored fails the test.
//!
//! The instance mapping is Go's `contracttest` mapping, copied as the design decides until
//! R3 lifts it into one data file. A member whose name starts with `_` is a note for a
//! reader, not wire data, and is stripped at every depth first.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::de::DeserializeOwned;
use serde_json::Value;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixtures_dir() -> PathBuf {
    root().join("docs/proposals/forge/core-platform/fixtures")
}

fn samples_dir() -> PathBuf {
    root().join("contract/samples")
}

/// Decodes `value` as `T` through `serde_ignored`, and fails on any member `T` ignored.
fn strict<T: DeserializeOwned>(value: &Value) -> Result<()> {
    let mut ignored = Vec::new();
    let decoded: Result<T, _> =
        serde_ignored::deserialize(value.clone(), |path| ignored.push(path.to_string()));
    decoded.context("does not decode")?;
    ensure!(ignored.is_empty(), "members the type ignored: {ignored:?}");
    Ok(())
}

/// The generated type each schema a fixture or sample names decodes into.
fn decode(schema: &str, value: &Value) -> Result<()> {
    use sw_contract as c;
    match schema {
        "AWSSession" => strict::<c::AwsSession>(value),
        "AWSSync" => strict::<c::AwsSync>(value),
        "BundleManifest" => strict::<c::BundleManifest>(value),
        "CapabilityDescriptor" => strict::<c::CapabilityDescriptor>(value),
        "CatalogueRow" => strict::<c::CatalogueRow>(value),
        "CoverageEntry" => strict::<c::CoverageEntry>(value),
        "Decision" => strict::<c::Decision>(value),
        "Entry" => strict::<c::Entry>(value),
        "ErrorDetail" => strict::<c::ErrorDetail>(value),
        "ErrorResponse" => strict::<c::ErrorResponse>(value),
        "EvidenceRef" => strict::<c::EvidenceRef>(value),
        "Fleet" => strict::<c::Fleet>(value),
        "GatewayStatus" => strict::<c::GatewayStatus>(value),
        "Generations" => strict::<c::Generations>(value),
        "HostnameCheck" => strict::<c::HostnameCheck>(value),
        "HostnameRules" => strict::<c::HostnameRules>(value),
        "Intent" => strict::<c::Intent>(value),
        "Lease" => strict::<c::Lease>(value),
        "LeaseDeclaration" => strict::<c::LeaseDeclaration>(value),
        "ModuleRow" => strict::<c::ModuleRow>(value),
        "NotificationRow" => strict::<c::NotificationRow>(value),
        "NotificationRule" => strict::<c::NotificationRule>(value),
        "Observation" => strict::<c::Observation>(value),
        "Operation" => strict::<c::Operation>(value),
        "OwnershipRow" => strict::<c::OwnershipRow>(value),
        "Peer" => strict::<c::Peer>(value),
        "PeerClaim" => strict::<c::PeerClaim>(value),
        "PlacementApply" => strict::<c::PlacementApply>(value),
        "PlacementLedger" => strict::<c::PlacementLedger>(value),
        "PlacementPlan" => strict::<c::PlacementPlan>(value),
        "PlacementRequirements" => strict::<c::PlacementRequirements>(value),
        "ProviderRow" => strict::<c::ProviderRow>(value),
        "ProxyCredential" => strict::<c::ProxyCredential>(value),
        "SchemaDocument" => strict::<c::SchemaDocument>(value),
        "UpgradeResult" => strict::<c::UpgradeResult>(value),
        "View" => strict::<c::View>(value),
        "VPNPlacement" => strict::<c::VpnPlacement>(value),
        "VPNStatus" => strict::<c::VpnStatus>(value),
        "WorkspaceRunResult" => strict::<c::WorkspaceRunResult>(value),
        "WorkspaceStepResult" => strict::<c::WorkspaceStepResult>(value),
        other => bail!("no generated type is mapped for {other}"),
    }
}

/// One instance inside a fixture: an RFC 6901 pointer, where `*` is every element of an
/// array, and its schema. An empty pointer is the whole document.
type Member = (&'static str, &'static str);

/// Every JSON fixture and the instances it holds. When a file's root is not itself an
/// instance, every top-level member must be listed, so nothing is skipped.
const KERNEL_FIXTURES: &[(&str, &[Member])] = &[
    ("intent-start-machine.json", &[("", "Intent")]),
    ("intent-delegated-agent.json", &[("", "Intent")]),
    ("operation-start-accepted.json", &[("", "Operation")]),
    ("operation-provision-composite.json", &[("", "Operation")]),
    ("operation-waiting-event.json", &[("", "Operation")]),
    (
        "operation-faulted-restart-limit.json",
        &[("", "Operation"), ("/result/error", "ErrorDetail")],
    ),
    (
        "operation-outcome-unknown.json",
        &[("", "Operation"), ("/result/error", "ErrorDetail")],
    ),
    (
        "operation-interaction-vpn-code.json",
        &[
            ("/operation", "Operation"),
            ("/answer_intent", "Intent"),
            ("/stale_answer_error", "ErrorDetail"),
        ],
    ),
    (
        "operation-undo-compensation.json",
        &[
            ("/original", "Operation"),
            ("/undo_intent", "Intent"),
            ("/compensation", "Operation"),
            ("/refusal_without_compensation", "ErrorResponse"),
        ],
    ),
    (
        "operation-steer-provision.json",
        &[
            ("/steer_intent", "Intent"),
            ("/journal/*", "Entry"),
            ("/when_busy_refusal", "ErrorResponse"),
        ],
    ),
    (
        "operation-workspace-leases.json",
        &[
            ("/journal/*", "Entry"),
            ("/test_result", "WorkspaceRunResult"),
            ("/step_result", "WorkspaceStepResult"),
            (
                "/lease_declarations/workspace.edit.v1/*",
                "LeaseDeclaration",
            ),
            ("/lease_declarations/test.run.v1/*", "LeaseDeclaration"),
        ],
    ),
    (
        "operation-recurring-pipelines.json",
        &[
            ("/operation", "Operation"),
            ("/operation/result/coverage/*", "CoverageEntry"),
            ("/notifications", "View"),
            ("/notifications/rules/*", "NotificationRule"),
            ("/notifications/rows/*", "NotificationRow"),
        ],
    ),
    (
        "delegation-proxy.json",
        &[
            ("/credential", "ProxyCredential"),
            ("/intent", "Intent"),
            ("/issued", "Operation"),
            ("/admitted", "Operation"),
            ("/refusals/audience", "ErrorResponse"),
            ("/refusals/issuer", "ErrorResponse"),
            ("/refusals/expired", "ErrorResponse"),
        ],
    ),
    (
        "delegation-proxy-person.json",
        &[
            ("/credential", "ProxyCredential"),
            ("/decision", "Decision"),
            ("/run_credential", "ProxyCredential"),
        ],
    ),
    (
        "operation-remote-child.json",
        &[
            ("/parent", "Operation"),
            ("/journal/*", "Entry"),
            ("/child", "Operation"),
        ],
    ),
    (
        "placement-plan.json",
        &[
            ("/providers", "View"),
            ("/providers/rows/*", "CatalogueRow"),
            ("/providers/rows/*/current", "ProviderRow"),
            ("/requirements", "PlacementRequirements"),
            ("/plan", "PlacementPlan"),
            ("/apply", "Intent"),
            ("/admitted", "Operation"),
            ("/admitted/arguments", "PlacementApply"),
            ("/ledger", "PlacementLedger"),
            ("/refusals/lease_held", "ErrorResponse"),
            ("/refusals/stale", "ErrorResponse"),
            ("/refusals/expired", "ErrorResponse"),
        ],
    ),
    (
        "bundle-lifecycle.json",
        &[
            ("/manifest", "BundleManifest"),
            ("/registry_before", "View"),
            ("/registry_after", "View"),
            ("/registry_after/rows/*", "CapabilityDescriptor"),
            ("/invocation/intent", "Intent"),
            ("/invocation/accepted", "Operation"),
            ("/invocation/paused", "Operation"),
            ("/invocation/settled", "Operation"),
            ("/upgrade/in_flight", "Operation"),
            ("/upgrade/after", "Operation"),
            ("/module_rows/*", "ModuleRow"),
            ("/modules", "View"),
            ("/modules/rows/*", "ModuleRow"),
            ("/refusals/collision", "ErrorDetail"),
            ("/refusals/ambiguous_binding", "ErrorResponse"),
            ("/refusals/drained", "ErrorResponse"),
            ("/refusals/retained", "ErrorDetail"),
        ],
    ),
    (
        "host-subprocess.json",
        &[
            ("/manifest", "BundleManifest"),
            ("/registry", "View"),
            ("/registry/rows/*", "CapabilityDescriptor"),
            ("/invocation/intent", "Intent"),
            ("/invocation/accepted", "Operation"),
            ("/invocation/paused", "Operation"),
            ("/invocation/settled", "Operation"),
            ("/isolation/killed", "Operation"),
            ("/isolation/timed_out", "Operation"),
            ("/isolation/flooded", "Operation"),
            ("/isolation/exited_in_hello", "Operation"),
            ("/module_rows/*", "ModuleRow"),
            ("/modules", "View"),
            ("/modules/rows/*", "ModuleRow"),
            ("/refusals/exited", "ErrorDetail"),
            ("/refusals/timeout", "ErrorDetail"),
            ("/refusals/protocol", "ErrorDetail"),
            ("/refusals/untrusted", "ErrorDetail"),
            // ask/exchange is host protocol frames, which the contract does not describe.
            ("/ask/waiting", "Operation"),
            ("/ask/decisions", "View"),
            ("/ask/answer", "Intent"),
            ("/ask/settled", "Operation"),
            ("/ask/cancelled", "Operation"),
            ("/ask/expired", "Operation"),
        ],
    ),
    ("lease-workspace-writer.json", &[("", "Lease")]),
    ("decision-ask-and-saved.json", &[("", "Decision")]),
    ("decision-access-grant-ask.json", &[("", "Decision")]),
    ("decision-access-grant-ceiling.json", &[("", "Decision")]),
    ("decision-gateway-ask.json", &[("", "Decision")]),
    ("error-intent-conflict.json", &[("", "ErrorResponse")]),
    ("error-stale-generation.json", &[("", "ErrorResponse")]),
    ("error-duplicate-identity.json", &[("", "ErrorResponse")]),
    ("view-machines.json", &[("", "View")]),
    ("view-daemon.json", &[("", "View")]),
    (
        "view-resume.json",
        &[("", "View"), ("/pinned", "Generations")],
    ),
    ("view-decisions.json", &[("", "View")]),
    ("view-generations.json", &[("", "View")]),
    (
        "view-registry.json",
        &[("", "View"), ("/rows/*", "CapabilityDescriptor")],
    ),
    (
        "view-evidence-packet.json",
        &[
            ("", "View"),
            ("/rows/*/observations/*", "Observation"),
            ("/rows/*/coverage/*", "CoverageEntry"),
            ("/rows/*/evidence", "EvidenceRef"),
        ],
    ),
    (
        "envelope-extension-invoke.json",
        &[
            ("/descriptor", "CapabilityDescriptor"),
            ("/schema_document", "SchemaDocument"),
            ("/intent", "Intent"),
            ("/result_view", "View"),
            ("/refusals/unknown_capability", "ErrorResponse"),
            ("/refusals/capability_unsupported", "ErrorResponse"),
            ("/refusals/schema_changed", "ErrorResponse"),
        ],
    ),
];

/// Fixtures that hold one Entry per line.
const JOURNAL_FIXTURES: &[&str] = &["journal-start-machine.jsonl"];

/// Fixtures with no contract schema: the YAML files have their own loaders, and the trace is
/// the policy evaluator's output beside a Decision.
const NOT_DECODED: &[(&str, &str)] = &[
    ("README.md", "documentation"),
    ("policy-rules.yaml", "policy evaluator input"),
    ("client-s1.yaml", "client fixture for the Rust client core"),
    (
        "decision-trace.json",
        "policy evaluator output; no contract schema",
    ),
    (
        "condition-reach.json",
        "Track F0 condition row fixture; decoded strictly by forge-conditions and Go contracttest",
    ),
    (
        "offer-ssh-forward.json",
        "Track F0 offer fixture; decoded strictly by forge-conditions and Go contracttest",
    ),
    (
        "offer-tailscale-guest.json",
        "Track F0 offer fixture; decoded strictly by forge-conditions and Go contracttest",
    ),
    (
        "recipe-schema.json",
        "Track F0 JSON Schema 2020-12 recipe schema; checked by forge-conditions and Go contracttest",
    ),
    (
        "plan-three-paths.yaml",
        "Track F0 planner cases fixture; decoded strictly by forge-conditions and Go contracttest",
    ),
];

/// Every sample the Go mapping writes and the schema it is an instance of. A `[]` schema is
/// an array of instances.
const SAMPLES: &[(&str, &str)] = &[
    ("aws-session-expired.json", "AWSSession"),
    ("aws-session.json", "AWSSession"),
    ("aws-sync.json", "AWSSync"),
    ("error-attempt-superseded.json", "ErrorResponse"),
    ("error-explained.json", "ErrorResponse"),
    ("error-gateway-unreachable.json", "ErrorResponse"),
    ("fleet-runtime.json", "Fleet"),
    ("fleet.json", "Fleet"),
    ("gateway-disk-retained.json", "GatewayStatus"),
    ("gateway-running.json", "GatewayStatus"),
    ("gateway-unreachable.json", "GatewayStatus"),
    ("hostname-not-protected.json", "HostnameCheck"),
    ("hostname-via-gateway.json", "HostnameCheck"),
    ("kernel-error-attempt-superseded.json", "ErrorResponse"),
    ("kernel-error-decision-pending.json", "ErrorResponse"),
    ("kernel-error-intent-conflict.json", "ErrorResponse"),
    ("kernel-error-stale-generation.json", "ErrorResponse"),
    ("kernel-error-when-busy-rejected.json", "ErrorResponse"),
    ("kernel-journal-start-machine.json", "[]Entry"),
    ("kernel-operation-interaction-vpn-code.json", "Operation"),
    ("kernel-operation-start-accepted.json", "Operation"),
    ("kernel-operation-start-settled.json", "Operation"),
    ("kernel-placement-plan.json", "PlacementPlan"),
    ("kernel-view-build-plan.json", "View"),
    ("kernel-view-build-record.json", "View"),
    ("kernel-view-daemon.json", "View"),
    ("kernel-view-decisions.json", "View"),
    ("kernel-view-diagnosis.json", "View"),
    ("kernel-view-facts.json", "View"),
    ("kernel-view-machines.json", "View"),
    ("kernel-view-namespace.json", "View"),
    ("kernel-view-notifications.json", "View"),
    ("kernel-view-ownership.json", "View"),
    ("kernel-view-pipelines.json", "View"),
    ("kernel-view-providers.json", "View"),
    ("kernel-view-readiness.json", "View"),
    ("kernel-view-registry.json", "View"),
    ("kernel-view-rules.json", "View"),
    ("kernel-view-vpn.json", "View"),
    ("peer-claim-v2.json", "PeerClaim"),
    ("placement-native-connected.json", "VPNPlacement"),
    ("placement-native-stopped.json", "VPNPlacement"),
    ("placement-remote.json", "VPNPlacement"),
    ("rules-added.json", "HostnameRules"),
    ("rules.json", "HostnameRules"),
    ("upgrade-available.json", "UpgradeResult"),
    ("upgrade-kept.json", "UpgradeResult"),
    ("upgrade-replaced.json", "UpgradeResult"),
    ("vpn-connected.json", "VPNStatus"),
    ("vpn-needs-code.json", "VPNStatus"),
    ("vpn-paused.json", "VPNStatus"),
];

fn read_json(path: &Path) -> Result<Value> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not JSON", path.display()))
}

/// Removes every `_`-prefixed member, at every depth.
fn strip_notes(value: Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .into_iter()
                .filter(|(key, _)| !key.starts_with('_'))
                .map(|(key, child)| (key, strip_notes(child)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(strip_notes).collect()),
        other => other,
    }
}

/// The values an RFC 6901 pointer names, expanding `*` over array elements.
fn resolve<'a>(document: &'a Value, pointer: &str) -> Vec<&'a Value> {
    if pointer.is_empty() {
        return vec![document];
    }
    let mut current = vec![document];
    for raw in pointer.trim_start_matches('/').split('/') {
        let token = raw.replace("~1", "/").replace("~0", "~");
        current = current
            .into_iter()
            .flat_map(|value| match value {
                Value::Object(object) => object.get(&token).into_iter().collect::<Vec<_>>(),
                Value::Array(items) if token == "*" => items.iter().collect(),
                Value::Array(items) => token
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| items.get(i))
                    .into_iter()
                    .collect(),
                _ => Vec::new(),
            })
            .collect();
    }
    current
}

/// Fails when a fixture's root holds instances and one of its top-level members has no
/// schema in the table. A group such as `refusals` is covered when each of its members is.
fn every_top_level_member_listed(document: &Value, members: &[Member]) -> Result<()> {
    if members.iter().any(|(pointer, _)| pointer.is_empty()) {
        return Ok(());
    }
    let object = document
        .as_object()
        .context("a fixture of several instances must be a JSON object")?;
    let listed: BTreeSet<&str> = members
        .iter()
        .filter_map(|(pointer, _)| pointer.trim_start_matches('/').split('/').next())
        .collect();
    let mut missing = Vec::new();
    for (key, value) in object {
        if listed.contains(key.as_str()) {
            continue;
        }
        let group_listed = value.as_object().is_some_and(|group| {
            group.keys().all(|member| {
                let pointer = format!("/{key}/{member}");
                members.iter().any(|(listed, _)| *listed == pointer)
            })
        });
        if !group_listed {
            missing.push(key.clone());
        }
    }
    ensure!(
        missing.is_empty(),
        "top-level members with no schema: {missing:?}"
    );
    Ok(())
}

#[test]
fn every_kernel_fixture_is_mapped() -> Result<()> {
    let mut unmapped = Vec::new();
    for entry in std::fs::read_dir(fixtures_dir())? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        let mapped = KERNEL_FIXTURES.iter().any(|(file, _)| *file == name)
            || JOURNAL_FIXTURES.contains(&name.as_str())
            || NOT_DECODED.iter().any(|(file, _)| *file == name)
            // Every scenario file is scenario runner input, not a contract instance.
            || (name.starts_with("scenario-") && name.ends_with(".yaml"));
        if !mapped {
            unmapped.push(name);
        }
    }
    ensure!(
        unmapped.is_empty(),
        "add these to KERNEL_FIXTURES, JOURNAL_FIXTURES or NOT_DECODED: {unmapped:?}"
    );
    Ok(())
}

#[test]
fn every_kernel_fixture_decodes_strictly() -> Result<()> {
    let mut failures = Vec::new();
    let mut instances = 0;
    for (file, members) in KERNEL_FIXTURES {
        let document = strip_notes(read_json(&fixtures_dir().join(file))?);
        if let Err(e) = every_top_level_member_listed(&document, members) {
            failures.push(format!("{file}: {e:#}"));
        }
        for (pointer, schema) in *members {
            let values = resolve(&document, pointer);
            if values.is_empty() {
                failures.push(format!("{file}: nothing at {pointer:?} for {schema}"));
            }
            for (i, value) in values.into_iter().enumerate() {
                instances += 1;
                if let Err(e) = decode(schema, value) {
                    failures.push(format!("{file}{pointer}#{i} as {schema}: {e:#}"));
                }
            }
        }
    }
    for file in JOURNAL_FIXTURES {
        let text = std::fs::read_to_string(fixtures_dir().join(file))?;
        let mut lines = 0;
        for (n, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            lines += 1;
            instances += 1;
            let value = strip_notes(serde_json::from_str(line)?);
            if let Err(e) = decode("Entry", &value) {
                failures.push(format!("{file} line {} as Entry: {e:#}", n + 1));
            }
        }
        ensure!(lines > 0, "{file} has no entries");
    }
    ensure!(
        failures.is_empty(),
        "{} of {instances} instances failed:\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
    Ok(())
}

#[test]
fn every_sample_is_mapped() -> Result<()> {
    let mut unmapped = Vec::new();
    for entry in std::fs::read_dir(samples_dir())? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if !SAMPLES.iter().any(|(file, _)| *file == name) {
            unmapped.push(name);
        }
    }
    ensure!(unmapped.is_empty(), "add these to SAMPLES: {unmapped:?}");
    Ok(())
}

#[test]
fn every_sample_decodes_strictly() -> Result<()> {
    let mut failures = Vec::new();
    for (file, schema) in SAMPLES {
        let document = strip_notes(read_json(&samples_dir().join(file))?);
        let result = match schema.strip_prefix("[]") {
            Some(item) => match document.as_array() {
                Some(items) if !items.is_empty() => {
                    items.iter().try_for_each(|value| decode(item, value))
                }
                _ => Err(anyhow::anyhow!("not a non-empty array")),
            },
            None => decode(schema, &document),
        };
        if let Err(e) = result {
            failures.push(format!("{file} as {schema}: {e:#}"));
        }
    }
    ensure!(
        failures.is_empty(),
        "{} of {} samples failed:\n  {}",
        failures.len(),
        SAMPLES.len(),
        failures.join("\n  ")
    );
    Ok(())
}

#[test]
fn a_member_the_type_does_not_declare_fails_the_decode() -> Result<()> {
    let operation = strip_notes(read_json(
        &fixtures_dir().join("operation-start-accepted.json"),
    )?);
    decode("Operation", &operation)?;
    for pointer in ["", "/authority"] {
        let mut extra = operation.clone();
        let Some(Value::Object(object)) = extra.pointer_mut(pointer) else {
            bail!("operation-start-accepted.json has no object at {pointer:?}");
        };
        object.insert("undeclared".into(), Value::Bool(true));
        let Err(error) = decode("Operation", &extra) else {
            bail!("an undeclared member at {pointer:?} was accepted");
        };
        ensure!(format!("{error:#}").contains("undeclared"), "{error:#}");
    }
    Ok(())
}

/// The ownership View's rows are the contract's `OwnershipRow`, each decoded strictly: an
/// unknown with its resolutions, unaccounted work and a sealed checkpoint.
#[test]
fn the_ownership_views_rows_are_ownership_rows() -> Result<()> {
    let page = strip_notes(read_json(
        &samples_dir().join("kernel-view-ownership.json"),
    )?);
    let rows = resolve(&page, "/rows/*");
    ensure!(rows.len() == 3, "the sample holds three rows");
    for row in rows {
        decode("OwnershipRow", row)?;
    }
    Ok(())
}
