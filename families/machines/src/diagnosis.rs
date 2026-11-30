//! `diagnosis.network.v1` and the `diagnosis` View: repeatable reads that compose what
//! Somewhere already observes with the checks a symptom needs, and keep the evidence, the
//! inferred causes and the recoveries apart. A diagnosis guesses no credential, changes no
//! data, touches no network setting, and runs none of the recoveries it names.
//!
//! - **The network profile** is the host's: configured accounts and the AWS session from their
//!   Views, the work VPN tunnel and the routes to the private network.
//!
//! **The verdict** is [`Verdict`], decided once from the checks and the findings: a fault
//! when anything was found, unknown when a required check did not run, and no fault in the
//! checked evidence otherwise, so missing evidence is never a healthy result.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_kernel_types::CoverageStatus;

mod network;
mod read;

pub use network::{Destination, NetworkInputs, Tunnel, network};
pub(crate) use read::{Network, read_action};

/// The capability, the reads fold and the packet.
pub const NETWORK: &str = <read::Network as sw_verb::Verb>::NAME;
pub const VIEW: &str = "diagnosis";
pub const NETWORK_READS: &str = "diagnosis-network-reads";

/// What a diagnosis concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// At least one cause was found.
    #[serde(rename = "fault_found")]
    FaultFound,
    /// Every required check ran and none points to a cause; what did not run is named.
    #[serde(rename = "no_fault_in_checked_evidence")]
    NoFaultInCheckedEvidence,
    /// Nothing was found because evidence is missing: never a healthy result.
    Unknown,
}

impl Verdict {
    /// The verdict of `checks` and `findings`.
    pub fn of(checks: &[Check], findings: &[Finding]) -> Self {
        if !findings.is_empty() {
            Verdict::FaultFound
        } else if checks
            .iter()
            .any(|c| c.required && c.status != CoverageStatus::Checked)
        {
            Verdict::Unknown
        } else {
            Verdict::NoFaultInCheckedEvidence
        }
    }

    /// What the verdict rests on, naming what it could not check.
    pub fn detail(self, checks: &[Check]) -> String {
        let base = match self {
            Verdict::FaultFound => "The findings are inferred from the observations they name.",
            Verdict::NoFaultInCheckedEvidence => {
                "Every required check ran and none points to a cause."
            }
            Verdict::Unknown => {
                "Nothing was found, and a required check did not run: this is missing evidence, not a healthy result."
            }
        };
        let unchecked: Vec<String> = checks
            .iter()
            .filter(|c| c.status != CoverageStatus::Checked)
            .map(|c| format!("{} ({})", c.name, status_text(c.status)))
            .collect();
        if unchecked.is_empty() {
            base.to_owned()
        } else {
            format!("{base} Not checked: {}.", unchecked.join(", "))
        }
    }
}

fn status_text(status: CoverageStatus) -> String {
    serde_json::to_value(status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// One piece of evidence: what was checked, its status, its value when checked, why when
/// not, and the selector of its value in the facts the diagnosis read.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Check {
    pub name: String,
    pub source: String,
    pub status: CoverageStatus,
    pub value: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Whether finding nothing is a result or missing evidence turns on this check.
    pub required: bool,
}

impl Check {
    fn new(name: &str, source: &str, status: CoverageStatus, value: Value) -> Self {
        Self {
            name: name.to_owned(),
            source: source.to_owned(),
            status,
            value,
            detail: None,
            selector: None,
            required: false,
        }
    }

    fn required(mut self) -> Self {
        self.required = true;
        self
    }

    fn because(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

/// A supported next step: a capability to submit or a command to run where the person
/// acts, its effect class and why. Diagnosing runs none of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Recovery {
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub effect: &'static str,
    pub reason: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<String>,
}

fn command(title: &str, command: &str, effect: &'static str, reason: &str) -> Recovery {
    Recovery {
        title: title.into(),
        capability: None,
        command: Some(command.into()),
        effect,
        reason: reason.into(),
        prerequisites: Vec::new(),
    }
}

fn capability(title: &str, capability: &str, effect: &'static str, reason: &str) -> Recovery {
    Recovery {
        title: title.into(),
        capability: Some(capability.into()),
        command: None,
        effect,
        reason: reason.into(),
        prerequisites: Vec::new(),
    }
}

/// One inferred cause: an interpretation of the checks it names, with its recoveries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub cause: String,
    pub detail: String,
    pub based_on: Vec<String>,
    pub recoveries: Vec<Recovery>,
}

/// One profile's checks, findings and verdict.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Diagnosis {
    pub profile: &'static str,
    pub verdict: Verdict,
    pub checks: Vec<Check>,
    pub findings: Vec<Finding>,
}

impl Diagnosis {
    fn of(profile: &'static str, checks: Vec<Check>, findings: Vec<Finding>) -> Self {
        Self {
            profile,
            verdict: Verdict::of(&checks, &findings),
            checks,
            findings,
        }
    }
}

/// The host's AWS session as the `aws` View holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostSession {
    /// No session is configured, or this daemon folds no `aws` View.
    NotRead(String),
    /// The View's last read failed.
    Unavailable(String),
    /// The session's state, with a note on the read.
    Read { state: String, note: String },
}
