//! `facts.observe.v1` and the `facts` View (rust-r2.md, commit 16; the agent workflows plan,
//! P1; the guest document `sw.session-facts/1`): a repeatable read of one running
//! machine's focused facts through its instance's guest path, which never starts a machine
//! and repairs nothing. The guest collects identity always, and checkout, toolchain,
//! listeners, readiness, database and configuration when selected, every group when none
//! is; a checkout needs a repository, so a read without one says so and names the flag.
//!
//! The read keeps its whole document as evidence. Its rows are one coverage line per group
//! asked and one observation per fact, each with the selector of its value in the guest's
//! document, and the `facts` packet serves the newest read of a machine within the agent
//! budget.
//!
//! **A group's coverage** is [`GroupCoverage`], decided once per group from how the read
//! went and what the guest collected: checked, not read because the machine was at rest,
//! not collected by an older companion, or unavailable. Go set a status string and a
//! detail in a `switch` over a nil document and a map of collected groups.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{GuestPath, RunRequest};
use sw_kernel_types::CoverageStatus;
use sw_verb::schemars::JsonSchema;

use crate::guest::{self, Reached};
use crate::target::Target;

mod observe;
mod probe_script;
mod session;

use probe_script::FACTS_PROBE_SCRIPT;

pub(crate) use observe::{GuestRead, Observe};
pub use session::{
    Checkout, Component, ComponentSource, Database, Identity, Probe, SessionFacts, Setting, Tool,
};

/// The capability, the reads fold and the packet.
pub const FACTS: &str = <observe::Observe as sw_verb::Verb>::NAME;
pub const VIEW: &str = "facts";
pub const READS: &str = "facts-reads";

/// The guest document's schema.
pub const SCHEMA: &str = "sw.session-facts/1";

/// One fact group, in the order a reader sees them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactGroup {
    Identity,
    Checkout,
    Toolchain,
    Listeners,
    Readiness,
    Database,
    Configuration,
}

impl FactGroup {
    pub const ALL: [FactGroup; 7] = [
        FactGroup::Identity,
        FactGroup::Checkout,
        FactGroup::Toolchain,
        FactGroup::Listeners,
        FactGroup::Readiness,
        FactGroup::Database,
        FactGroup::Configuration,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            FactGroup::Identity => "identity",
            FactGroup::Checkout => "checkout",
            FactGroup::Toolchain => "toolchain",
            FactGroup::Listeners => "listeners",
            FactGroup::Readiness => "readiness",
            FactGroup::Database => "database",
            FactGroup::Configuration => "configuration",
        }
    }
}

/// The read's arguments.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct FactsArguments {
    #[schemars(with = "String")]
    machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    repo: Option<GuestPath>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(schema_with = "sw_verb::schema::array")]
    fields: Vec<FactGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<crate::row::WireInstanceId>,
}

/// How one group of one read came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupCoverage {
    Checked,
    /// Not read, for the reason named: the machine was at rest.
    Unchecked(String),
    /// The guest's companion does not collect it.
    Unsupported(String),
    /// The read failed.
    Unavailable(String),
}

impl GroupCoverage {
    /// The group's coverage given how the read went and what the guest collected.
    pub fn of(
        group: FactGroup,
        reached: &Reached,
        facts: Option<&SessionFacts>,
        detail: Option<&str>,
    ) -> Self {
        let why = || detail.unwrap_or("Not read.").to_owned();
        match (reached, facts) {
            (Reached::AtRest(_), _) => GroupCoverage::Unchecked(why()),
            (Reached::Unsupported(_), _) => GroupCoverage::Unsupported(why()),
            (_, Some(facts)) if facts.collected(group) => GroupCoverage::Checked,
            (_, Some(_)) => GroupCoverage::Unsupported(format!(
                "The guest's companion does not collect {}; update it with sw machine sync-cli.",
                group.as_str()
            )),
            (_, None) => GroupCoverage::Unavailable(why()),
        }
    }

    pub fn status(&self) -> CoverageStatus {
        match self {
            GroupCoverage::Checked => CoverageStatus::Checked,
            GroupCoverage::Unchecked(_) => CoverageStatus::Unchecked,
            GroupCoverage::Unsupported(_) => CoverageStatus::Unsupported,
            GroupCoverage::Unavailable(_) => CoverageStatus::Unavailable,
        }
    }

    fn detail(&self) -> Option<&str> {
        match self {
            GroupCoverage::Checked => None,
            GroupCoverage::Unchecked(d)
            | GroupCoverage::Unsupported(d)
            | GroupCoverage::Unavailable(d) => Some(d),
        }
    }
}

/// What every row of one read carries: its subject, the machine and how it was read.
pub(crate) struct Frame<'a> {
    pub(crate) subject: &'a str,
    pub(crate) machine: &'a str,
    pub(crate) state: &'a str,
    pub(crate) external_id: Option<&'a str>,
}

impl Frame<'_> {
    pub(crate) fn coverage(
        &self,
        name: &str,
        source: String,
        status: CoverageStatus,
        detail: Option<&str>,
    ) -> Value {
        json!({
            "key": format!("{}|coverage|{name}", self.subject),
            "subject": self.subject,
            "kind": "coverage",
            "machine": self.machine,
            "state": self.state,
            "external_id": self.external_id,
            "source": source,
            "status": status,
            "complete": status == CoverageStatus::Checked,
            "detail": detail,
        })
    }

    pub(crate) fn row(&self, field: &str, members: Value) -> Value {
        let mut row = json!({
            "key": format!("{}|{field}", self.subject),
            "subject": self.subject,
            "kind": "row",
            "machine": self.machine,
            "state": self.state,
            "external_id": self.external_id,
            "field": field,
        });
        if let (Some(row), Value::Object(members)) = (row.as_object_mut(), members) {
            row.extend(members);
        }
        row
    }
}

fn non_empty(text: &str) -> Value {
    if text.is_empty() {
        Value::Null
    } else {
        json!(text)
    }
}

/// One observed fact: its group, value and selector, or a null value with why.
fn fact(frame: &Frame<'_>, group: FactGroup, field: &str, value: Value, selector: &str) -> Value {
    let detail = value.is_null().then_some("The guest did not report it.");
    frame.row(
        field,
        json!({
            "group": group.as_str(),
            "meaning": "observed",
            "source": format!("guest:{}", frame.machine),
            "value": value,
            "status": CoverageStatus::Checked,
            "selector": selector,
            "detail": detail,
        }),
    )
}

/// One checked group's facts.
fn group_rows(
    frame: &Frame<'_>,
    group: FactGroup,
    f: &SessionFacts,
    repo: Option<&GuestPath>,
) -> Vec<Value> {
    let at =
        |field: &str, value: Value, selector: String| fact(frame, group, field, value, &selector);
    match group {
        FactGroup::Identity => vec![
            at("identity.hostname", non_empty(&f.identity.hostname), "/facts/identity/hostname".into()),
            at("identity.boot_id", non_empty(&f.identity.boot_id), "/facts/identity/boot_id".into()),
            at("identity.sw_version", non_empty(&f.identity.sw_version), "/facts/identity/sw_version".into()),
        ],
        FactGroup::Checkout => match &f.checkout {
            None => vec![frame.row(
                "checkout",
                json!({
                    "group": group.as_str(),
                    "meaning": "observed",
                    "source": format!("guest:{}", frame.machine),
                    "value": null,
                    "status": CoverageStatus::Checked,
                    "detail": match repo {
                        None => format!("No repository was selected, so no checkout was read: ask again with repo, such as {{\"machine\": \"{}\", \"repo\": \"services/api\"}}.", frame.machine),
                        Some(repo) => format!("The guest returned no checkout for {repo}."),
                    },
                }),
            )],
            Some(c) => vec![
                at("checkout.path", non_empty(&c.path), "/facts/checkout/path".into()),
                at("checkout.present", json!(c.present), "/facts/checkout/present".into()),
                at("checkout.branch", non_empty(&c.branch), "/facts/checkout/branch".into()),
                at("checkout.commit", non_empty(&c.commit), "/facts/checkout/commit".into()),
                at("checkout.changed", json!(c.changed), "/facts/checkout/changed".into()),
            ],
        },
        FactGroup::Toolchain => f
            .toolchain
            .iter()
            .enumerate()
            .filter(|(_, t)| !t.login_path.is_empty() || !t.process_path.is_empty())
            .map(|(i, t)| {
                at(
                    &format!("toolchain.{}", t.name),
                    json!({"login_path": t.login_path, "process_path": t.process_path, "version": t.version}),
                    format!("/facts/toolchain/{i}"),
                )
            })
            .collect(),
        FactGroup::Listeners => f
            .components
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut value = json!({"port": c.port, "listening": c.running});
                if let Some(source) = &c.source {
                    value["source"] = json!({"state": source.state, "reasons": source.reasons});
                }
                at(&format!("listeners.{}", c.name), value, format!("/facts/components/{i}"))
            })
            .collect(),
        FactGroup::Readiness if f.readiness.is_empty() => {
            vec![at("readiness", json!([]), "/facts/readiness".into())]
        }
        FactGroup::Readiness => f
            .readiness
            .iter()
            .enumerate()
            .map(|(i, p)| {
                at(
                    &format!("readiness.{}", p.component),
                    json!({"status": p.status, "ready": p.ready, "path": p.path}),
                    format!("/facts/readiness/{i}"),
                )
            })
            .collect(),
        FactGroup::Database => vec![
            at("database.mode", non_empty(&f.database.mode), "/facts/database/mode".into()),
            at("database.ready", json!(f.database.ready), "/facts/database/ready".into()),
            at("database.tenant", non_empty(&f.database.tenant), "/facts/database/tenant".into()),
            at("database.fetched", non_empty(&f.database.fetched), "/facts/database/fetched".into()),
        ],
        FactGroup::Configuration => f
            .configuration
            .iter()
            .enumerate()
            .map(|(i, s)| at(&format!("configuration.{}", s.name), json!(s.value), format!("/facts/configuration/{i}")))
            .collect(),
    }
}

/// One facts read of a resolved machine: how it went, the guest's document as it came and
/// as this family reads it.
pub(crate) struct Collected {
    pub(crate) reached: Reached,
    pub(crate) document: Option<Value>,
    pub(crate) facts: Option<SessionFacts>,
    pub(crate) detail: Option<String>,
}

/// Reads `groups` of `target`, and `repo`'s checkout when named, through the guest path.
pub(crate) async fn collect(
    target: &Target,
    repo: Option<&GuestPath>,
    groups: &BTreeSet<FactGroup>,
) -> Collected {
    let mut argv = vec![
        "sh".to_owned(),
        "-c".into(),
        FACTS_PROBE_SCRIPT.into(),
        "sw-facts".into(),
    ];
    if let Some(repo) = repo {
        argv.extend(["--repo".to_owned(), repo.to_string()]);
    }
    if !groups.is_empty() {
        let named: Vec<&str> = groups.iter().map(|g| g.as_str()).collect();
        argv.extend(["--groups".to_owned(), named.join(",")]);
    }
    let mut reached = guest::ask_direct(
        &target.guest,
        RunRequest::home(&target.name, argv, guest::READ_TIMEOUT),
    )
    .await;
    let mut document = None;
    let mut facts = None;
    if let Reached::Answered(output) = &reached {
        match serde_json::from_slice::<Value>(&output.stdout) {
            Ok(value) => match serde_json::from_value::<SessionFacts>(value.clone()) {
                Ok(read) if read.schema == SCHEMA => {
                    facts = Some(read);
                    document = Some(value);
                }
                _ => {
                    reached = Reached::Unsupported(format!(
                        "The guest's facts are not a {SCHEMA} document."
                    ))
                }
            },
            Err(_) => {
                reached =
                    Reached::Unsupported(format!("The guest's facts are not a {SCHEMA} document."))
            }
        }
    }
    let detail = reached.detail(&target.qualified, FACTS);
    Collected {
        reached,
        document,
        facts,
        detail,
    }
}

/// The read's rows: a coverage line per group asked and the facts of each checked group.
fn rows(
    frame: &Frame<'_>,
    collected: &Collected,
    groups: &BTreeSet<FactGroup>,
    repo: Option<&GuestPath>,
) -> Vec<Value> {
    let asked: Vec<FactGroup> = if groups.is_empty() {
        FactGroup::ALL.to_vec()
    } else {
        groups.iter().copied().collect()
    };
    let mut out = vec![fact(
        frame,
        FactGroup::Identity,
        "machine.state",
        json!(frame.state),
        "/state",
    )];
    for group in asked {
        let coverage = GroupCoverage::of(
            group,
            &collected.reached,
            collected.facts.as_ref(),
            collected.detail.as_deref(),
        );
        out.push(frame.coverage(
            group.as_str(),
            format!("guest:{}/{}", frame.machine, group.as_str()),
            coverage.status(),
            coverage.detail(),
        ));
        match (&coverage, &collected.facts) {
            (GroupCoverage::Checked, Some(facts)) => {
                out.extend(group_rows(frame, group, facts, repo))
            }
            _ => out.push(frame.row(
                group.as_str(),
                json!({
                    "group": group.as_str(),
                    "meaning": "observed",
                    "source": format!("guest:{}", frame.machine),
                    "value": null,
                    "status": coverage.status(),
                    "detail": coverage.detail(),
                }),
            )),
        }
    }
    out
}

/// The read's arguments as a person writes them, for a next action.
pub(crate) fn read_action(subject: &str) -> (String, Value) {
    (FACTS.to_owned(), json!({"machine": subject}))
}

/// The readiness read a start's result names next, on the machine by its qualified name.
pub(crate) fn readiness_next(machine: &str) -> String {
    format!(
        "{FACTS} {}",
        json!({"machine": machine, "fields": ["readiness"]})
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_facts_probe_emits_canonical_session_facts_without_forge() {
        #[allow(clippy::disallowed_methods, reason = "unit test runs POSIX sh probe")]
        let out = std::process::Command::new("sh")
            .args([
                "-c",
                FACTS_PROBE_SCRIPT,
                "sw-facts",
                "--groups",
                "identity,toolchain",
            ])
            .output()
            .expect("run facts probe");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let value: Value = serde_json::from_slice(&out.stdout).expect("valid json");
        let parsed: SessionFacts = serde_json::from_value(value.clone()).expect("session facts");
        assert_eq!(parsed.schema, SCHEMA);
        assert!(!parsed.identity.hostname.is_empty());
        assert!(value["identity"].get("sw_version").is_some());
        assert!(value["identity"].get("forge_version").is_none());
    }
}
