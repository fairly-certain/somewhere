//! The client fixtures as records, so the Rust and Swift runners replay the same steps.
//! The file format is described at the top of
//! `docs/proposals/forge/core-platform/fixtures/client-s1.yaml`.

use serde_json::Value;

use crate::core::{Outcome, ReconcileReason, parse_rfc3339};
use crate::error::{CoreError, Result};
use crate::store::IntentState;

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ClientFixture {
    pub name: String,
    pub setup: FixtureSetup,
    pub steps: Vec<FixtureStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FixtureSamples {
    pub daemon: String,
    pub registry: String,
    pub machines: String,
    pub operation: String,
    pub journal: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FixtureSetup {
    pub clock_ms: i64,
    pub daemon_id: String,
    pub epoch: i64,
    pub build: String,
    /// Paths relative to the repository root.
    pub samples: FixtureSamples,
    pub client: String,
    pub receipt_ttl_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FixtureStep {
    pub name: String,
    pub advance_ms: u64,
    pub daemon: Vec<DaemonFault>,
    pub client: Vec<ClientAction>,
    pub expect: Expectation,
    pub then: Vec<DaemonFault>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DaemonFault {
    DropAfterAccepted,
    DropBeforeAccepted,
    Partition,
    Heal,
    Restart { epoch: i64 },
    Replace { id: String, epoch: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ClientAction {
    Submit {
        key: String,
        capability: String,
        arguments: String,
    },
    SubmitSame {
        key: String,
    },
    SaveDraft {
        key: String,
        capability: String,
        arguments: String,
    },
    Reconcile,
    Restart,
    Probe,
    /// Cancels the Operation the persisted Intent under key names.
    Cancel {
        key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, uniffi::Record)]
pub struct Expectation {
    pub outcome: Option<Outcome>,
    pub reason: Option<ReconcileReason>,
    pub new_operation: Option<bool>,
    pub intents: Vec<ExpectedIntent>,
    pub drafts: Option<u32>,
    pub daemon: Option<ExpectedDaemon>,
    pub session: Option<ExpectedSession>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ExpectedIntent {
    pub key: String,
    /// The Operation an Operation Intent is under; absent for a root Intent.
    pub parent: Option<String>,
    pub state: IntentState,
    pub authority: Option<String>,
    pub operation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, uniffi::Record)]
pub struct ExpectedDaemon {
    pub id: Option<String>,
    pub epoch: Option<i64>,
    pub intents_posted: Option<u64>,
    pub lookups: Option<u64>,
    pub operations: Option<u64>,
    pub effects: Option<u64>,
    pub unguarded: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, uniffi::Record)]
pub struct ExpectedSession {
    pub daemon: Option<String>,
    pub epoch: Option<i64>,
}

fn bad(detail: impl Into<String>) -> CoreError {
    CoreError::Invalid {
        detail: detail.into(),
    }
}

/// Reads a client fixture file.
#[uniffi::export]
pub fn load_client_fixture(path: String) -> Result<ClientFixture> {
    let text = std::fs::read_to_string(&path).map_err(|e| bad(format!("{path}: {e}")))?;
    parse_client_fixture(&text).map_err(|e| bad(format!("{path}: {e}")))
}

/// Parses a client fixture's YAML.
pub fn parse_client_fixture(text: &str) -> Result<ClientFixture> {
    // YAML 1.2 booleans, and a duplicate key is refused.
    let options = serde_saphyr::options!(strict_booleans: true);
    let doc: Value =
        serde_saphyr::from_str_with_options(text, options).map_err(|e| bad(e.to_string()))?;
    let setup = &doc["setup"];
    let samples = &setup["samples"];
    let fixture = ClientFixture {
        name: string(&doc["fixture"], "fixture")?,
        setup: FixtureSetup {
            clock_ms: parse_rfc3339(&string(&setup["clock"], "setup.clock")?)
                .ok_or_else(|| bad("setup.clock is not RFC 3339 in UTC"))?,
            daemon_id: string(&setup["daemon"]["id"], "setup.daemon.id")?,
            epoch: integer(&setup["daemon"]["epoch"], "setup.daemon.epoch")?,
            build: string(&setup["daemon"]["build"], "setup.daemon.build")?,
            samples: FixtureSamples {
                daemon: string(&samples["daemon"], "setup.samples.daemon")?,
                registry: string(&samples["registry"], "setup.samples.registry")?,
                machines: string(&samples["machines"], "setup.samples.machines")?,
                operation: string(&samples["operation"], "setup.samples.operation")?,
                journal: string(&samples["journal"], "setup.samples.journal")?,
            },
            client: string(&setup["client"]["name"], "setup.client.name")?,
            receipt_ttl_ms: duration(&setup["client"]["receipt_ttl"])?,
        },
        steps: doc["steps"]
            .as_array()
            .ok_or_else(|| bad("steps is a list"))?
            .iter()
            .map(step)
            .collect::<Result<_>>()?,
    };
    Ok(fixture)
}

fn string(v: &Value, what: &str) -> Result<String> {
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| bad(format!("{what} is a string")))
}

fn integer(v: &Value, what: &str) -> Result<i64> {
    v.as_i64()
        .ok_or_else(|| bad(format!("{what} is an integer")))
}

fn duration(v: &Value) -> Result<u64> {
    let text = v
        .as_str()
        .ok_or_else(|| bad("a duration is a string such as 7d"))?;
    let (number, unit) = text.split_at(text.len().saturating_sub(1));
    let n: u64 = number
        .parse()
        .map_err(|_| bad(format!("duration {text:?}")))?;
    let unit = match unit {
        "d" => 86_400_000,
        "h" => 3_600_000,
        "m" => 60_000,
        "s" => 1000,
        _ => return Err(bad(format!("duration {text:?} has no d, h, m or s"))),
    };
    Ok(n * unit)
}

fn list(v: &Value) -> Vec<Value> {
    match v {
        Value::Null => Vec::new(),
        Value::Array(items) => items.clone(),
        other => vec![other.clone()],
    }
}

/// A list entry: a bare word, or a one-member map.
fn tagged(v: &Value) -> Result<(String, Value)> {
    match v {
        Value::String(word) => Ok((word.clone(), Value::Null)),
        Value::Object(map) if map.len() == 1 => {
            let (k, v) = map.iter().next().expect("one member");
            Ok((k.clone(), v.clone()))
        }
        other => Err(bad(format!(
            "{other} is neither a word nor a one-member map"
        ))),
    }
}

fn fault(v: &Value) -> Result<DaemonFault> {
    let (name, value) = tagged(v)?;
    Ok(match (name.as_str(), value.as_str()) {
        ("drop_response", Some("after_accepted")) => DaemonFault::DropAfterAccepted,
        ("drop_response", Some("before_accepted")) => DaemonFault::DropBeforeAccepted,
        ("partition", _) => DaemonFault::Partition,
        ("heal", _) => DaemonFault::Heal,
        ("restart", _) => DaemonFault::Restart {
            epoch: integer(&value["epoch"], "restart.epoch")?,
        },
        ("replace", _) => DaemonFault::Replace {
            id: string(&value["id"], "replace.id")?,
            epoch: integer(&value["epoch"], "replace.epoch")?,
        },
        _ => return Err(bad(format!("unknown daemon fault {v}"))),
    })
}

fn action(v: &Value) -> Result<ClientAction> {
    let (name, value) = tagged(v)?;
    let intent = |value: &Value| -> Result<(String, String, String)> {
        Ok((
            string(&value["key"], "key")?,
            string(&value["capability"], "capability")?,
            value["arguments"].to_string(),
        ))
    };
    Ok(match name.as_str() {
        "submit" => {
            let (key, capability, arguments) = intent(&value)?;
            ClientAction::Submit {
                key,
                capability,
                arguments,
            }
        }
        "save_draft" => {
            let (key, capability, arguments) = intent(&value)?;
            ClientAction::SaveDraft {
                key,
                capability,
                arguments,
            }
        }
        "submit_same" => ClientAction::SubmitSame {
            key: string(&value, "submit_same")?,
        },
        "reconcile" => ClientAction::Reconcile,
        "restart" => ClientAction::Restart,
        "probe" => ClientAction::Probe,
        "cancel" => ClientAction::Cancel {
            key: string(&value, "cancel")?,
        },
        _ => return Err(bad(format!("unknown client action {v}"))),
    })
}

fn outcome(text: &str) -> Result<Outcome> {
    Ok(match text {
        "not_submitted" => Outcome::NotSubmitted,
        "unknown_acceptance" => Outcome::UnknownAcceptance,
        "accepted" => Outcome::Accepted,
        "reconciliation_required" => Outcome::ReconciliationRequired,
        "refused" => Outcome::Refused,
        _ => return Err(bad(format!("unknown outcome {text}"))),
    })
}

fn reason(text: &str) -> Result<ReconcileReason> {
    Ok(match text {
        "other_authority" => ReconcileReason::OtherAuthority,
        "receipt_expired" => ReconcileReason::ReceiptExpired,
        "epoch_changed" => ReconcileReason::EpochChanged,
        _ => return Err(bad(format!("unknown reason {text}"))),
    })
}

fn step(v: &Value) -> Result<FixtureStep> {
    let e = &v["expect"];
    let opt_str = |v: &Value| v.as_str().map(str::to_string);
    let opt_u64 = |v: &Value| v.as_u64();
    let expect = Expectation {
        outcome: e["outcome"].as_str().map(outcome).transpose()?,
        reason: e["reason"].as_str().map(reason).transpose()?,
        new_operation: e["new_operation"].as_bool(),
        intents: list(&e["intents"])
            .iter()
            .map(|i| {
                Ok(ExpectedIntent {
                    key: string(&i["key"], "intents.key")?,
                    parent: opt_str(&i["parent"]),
                    state: IntentState::parse(&string(&i["state"], "intents.state")?)
                        .ok_or_else(|| bad(format!("unknown state in {i}")))?,
                    authority: opt_str(&i["authority"]),
                    operation: opt_str(&i["operation"]),
                })
            })
            .collect::<Result<_>>()?,
        drafts: e["drafts"].as_u64().map(|n| n as u32),
        daemon: e.get("daemon").map(|d| ExpectedDaemon {
            id: opt_str(&d["id"]),
            epoch: d["epoch"].as_i64(),
            intents_posted: opt_u64(&d["intents_posted"]),
            lookups: opt_u64(&d["lookups"]),
            operations: opt_u64(&d["operations"]),
            effects: opt_u64(&d["effects"]),
            unguarded: opt_u64(&d["unguarded"]),
        }),
        session: e.get("session").map(|s| ExpectedSession {
            daemon: opt_str(&s["daemon"]),
            epoch: s["epoch"].as_i64(),
        }),
    };
    Ok(FixtureStep {
        name: string(&v["name"], "step name")?,
        advance_ms: match v.pointer("/clock/advance") {
            Some(d) => duration(d)?,
            None => 0,
        },
        daemon: list(&v["daemon"])
            .iter()
            .map(fault)
            .collect::<Result<_>>()?,
        client: list(&v["client"])
            .iter()
            .map(action)
            .collect::<Result<_>>()?,
        expect,
        then: list(&v["then"]).iter().map(fault).collect::<Result<_>>()?,
    })
}
